import argparse
import logging
import shlex
import subprocess
import zipfile
from pathlib import Path

from . import apfs_role, asset_stage, boot, boot_candidate, boot_lineage, boot_overlays, boot_transport, bootchain_build, components_build, data_prepare, device_check, device_fixes, image_extract, image_mount, maintenance_candidate, preboot_prepare, ramdisk_deploy, role_apply, role_helper_build, role_plan, runtime_build, source_boot, system_deploy, system_plan, ticket_fetch, ticketed_candidate, trustcache, volume_check, workflow
from .config import CONFIG, HOME, TARGETS, firmware_folder, load, save, settings
from .env_check import check
from .env_check import _which
from .firmware_audit import audit, discover, inventory
from .logging_utils import setup
from .runtime_build import sha256

MENU = """
  iOS 26.0.1 for iPhone XR (N841AP)  ·  Interactive CLI
  M  Make Custom · 从本地固件构建离线候选
  F  Flash       · 核对并执行分阶段设备安装
  1  环境与磁盘检查 (env)
  2  配置工作区与三份官方 IPSW (configure)
  8  Verify      · 校验本地 IPSW
  A  高级步骤与断点续跑
  0  退出
"""

ADVANCED_MENU = """
  3  Prepare · 校验 IPSW 并编译 4 个 arm64e 兼容库
  4  Ramdisk · 引导源构建维护 SSH Ramdisk
  5  Install · 写入兼容层与 A12 GPU/ML 资产 (mtree 校验)
  6  Boot    · 引导已构建/导入的 iOS 26.0.1 启动包
  7  Adopt   · 导入已有离线校验启动包 (adopt)
  9  Build Runtime · 编译 4 个 arm64e 兼容库
  10 Stage Assets · 从本地 iPad 系统挂载点暂存 A12 数据资产
  11 Device · 只读确认当前设备为 XR 18.7.12 (22H390)
  12 TrustCache · 离线生成包含暂存组件的候选缓存
  13 Build Components · 对 4 个系统组件弱链接并重签
  14 Extract Image · 从本地 IPSW 提取并校验 OS 镜像
  15 Prepare Offline · 提取、只读挂载并构建本地兼容产物
  16 Boot Candidate · 组装不含票据的离线启动候选文件
  17 Finalize Candidate · 用同一设备票据离线封装候选容器
  18 System Plan · 校验三份系统镜像与目标卷映射
  19 Volume Check · 只读检查维护环境 APFS 卷布局
  20 Populate Volumes · 从三份镜像填充独立 XR26 卷
  21 APFS Role Audit · 只读解析保存的卷超级块
  22 Plan Data Role · 从本地备份生成离线角色变更计划
  23 Build Role Helper · 编译带哈希守卫的维护工具
  24 Maintenance Candidate · 组装含新角色工具的维护候选包
  25 Finalize Maintenance · 用同一设备票据封装维护候选容器
  26 Boot Maintenance Draft · 校验并可选上传维护候选 RAM 镜像
  27 Boot Disk Draft · 校验并可选上传 iOS 26 磁盘启动候选
  28 Apply Data Role · 核验设备后切换 XR26-Data 角色
  29 Prepare Data · 创建并填充非加密 XR26-Data 卷
  30 Prepare Preboot · 从 XR26 cryptex 卷准备原生 Preboot
  31 Audit Boot Lineage · 只读追踪本地启动源包依赖链
  32 Stage XR Resources · 安装 XR 相机/ISP 与 Keychain 初始化
  33 Stage Boot Overlays · 安装早期启动包装器与 XR 无线固件
  34 Fetch Ticket · 为当前 XR DFU nonce 获取本地设备票据
  35 Stock Boot Inputs · 从三份 IPSW 提取并校验原始启动组件
  0  返回主菜单
"""


def ask_path(title, default=None):
    value = input(f"{title}" + (f" [{default}]" if default else "") + " > ").strip()
    if not value:
        if default:
            return Path(default).expanduser().resolve()
        raise ValueError("路径不能为空")
    if value.startswith(("'", '"')) or "\\ " in value:
        parts = shlex.split(value)
        if len(parts) != 1:
            raise ValueError("每次请选择一个路径")
        value = parts[0]
    return Path(value).expanduser().resolve()


def ask_yes(prompt: str) -> bool:
    return input(f"{prompt} [y/N] > ").strip().lower() in ("y", "yes")


def menu_tool_path(name: str, path: Path) -> Path:
    if path.is_file():
        print(f"{name}: {path}")
        return path
    selected = ask_path(f"请选择 {name} 可执行文件路径")
    if not selected.is_file():
        raise FileNotFoundError(f"{name} 不存在: {selected}")
    return selected


def configure(config_path, source):
    try:
        previous = settings(config_path)
    except ValueError:
        previous = {}
    defaults = {**discover(source), **previous}
    folder = ask_path("工作目录", defaults.get("workspace", HOME / "workspace"))
    config = dict(previous)
    config["workspace"] = str(folder)
    for key, (name, version, build, _) in TARGETS.items():
        while True:
            path = ask_path(f"{name} {version} ({build})", defaults.get(key))
            try:
                if not path.is_file() or path.suffix.lower() != ".ipsw":
                    raise ValueError("请选择本地 .ipsw 文件")
                if inventory(path)["role"] != key:
                    raise ValueError("机型不匹配")
            except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
                print(f"请重新选择，{exc}")
                continue
            config[key] = str(path)
            break
    (folder / "xr26-inspector").mkdir(parents=True, exist_ok=True)
    save(config_path, config)
    print(f"已保存 {config_path}")


def adopt_bundle(config_path: Path, bundle_dir: Path) -> None:
    boot_sh = boot.validate_bundle(bundle_dir)
    try:
        cfg = settings(config_path)
    except ValueError:
        cfg = {}
    cfg["adopted_bundle"] = str(boot_sh.parent)
    save(config_path, cfg)
    print(f"已导入并保存启动包: {boot_sh.parent}")


def built_binary_sources(config: dict) -> dict[str, Path]:
    root = Path(config["workspace"]) / "xr26-inspector"
    names = (("runtime", "l8keychain.dylib"), ("components", "securityd.patched"),
             ("runtime", "xra1n_coreauth.dylib"), ("components", "coreauthd.patched"),
             ("runtime", "xra1n_poster.dylib"), ("components", "PosterBoard.patched"),
             ("runtime", "xrcam.dylib"), ("components", "cameracaptured.patched"))
    result = {}
    for folder, name in names:
        path = root / folder / name
        report = load(root / folder / "build.json")
        record = report.get("files", {}).get(name, {})
        if not path.is_file() or record.get("sha256") != sha256(path):
            raise ValueError(f"构建产物缺失或与报告不符: {path}")
        result[name] = path
    return result


def runtime_sources() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "runtime"
    return checkout if checkout.is_dir() else Path(__file__).resolve().parent / "runtime"


def ssh_public_key_path(config: dict, private_key: Path | None) -> Path | None:
    explicit = []
    if private_key:
        explicit.extend((private_key.with_name(private_key.name + ".pub"),
                         private_key.with_suffix(private_key.suffix + ".pub")))
        existing = next((path.expanduser().resolve() for path in explicit if path.is_file()), None)
        if existing:
            return existing
        if private_key.expanduser().is_file() and config.get("workspace"):
            destination = Path(config["workspace"]) / "xr26-inspector/private/ssh-authorized_key.pub"
            destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                result = subprocess.run(["ssh-keygen", "-y", "-f", str(private_key.expanduser())],
                                        check=True, capture_output=True, text=True, timeout=15)
                public = result.stdout.strip()
                if public and "\n" not in public:
                    destination.write_text(public + "\n")
                    destination.chmod(0o644)
                    return destination
            except (OSError, subprocess.SubprocessError):
                pass
    candidates = []
    if config.get("workspace"):
        candidates.append(Path(config["workspace"]) / "private/control_ssh_rsa.pub")
        if config.get("xr"):
            candidates.append(Path(config["xr"]).expanduser().resolve().parent /
                              "work/ram-tests/private/control_ssh_rsa.pub")
    candidates.extend((Path.home() / ".ssh/id_ed25519.pub", Path.home() / ".ssh/id_rsa.pub"))
    existing = next((path.expanduser().resolve() for path in candidates if path.is_file()), None)
    return existing


def ssh_private_key_path(config: dict, explicit: Path | None) -> Path:
    candidates = []
    if explicit:
        candidates.append(explicit.expanduser().resolve())
    candidates.extend((Path.home() / ".ssh/id_ed25519", Path.home() / ".ssh/id_rsa"))
    if config.get("xr"):
        candidates.append(Path(config["xr"]).expanduser().resolve().parent /
                          "work/ram-tests/private/control_ssh_rsa")
    return next((path for path in candidates if path.is_file()), candidates[-1])


def main(argv=None):
    parser = argparse.ArgumentParser(description="iOS 26.0.1 for iPhone XR (N841AP) CLI")
    parser.add_argument(
        "action", nargs="?", default="menu",
        choices=["menu", "make-custom", "flash", "env", "configure", "prepare", "ramdisk", "install", "boot", "adopt", "verify", "full", "build-runtime", "stage-assets", "device", "trustcache", "build-components", "extract-image", "prepare-offline", "boot-candidate", "finalize-candidate", "system-plan", "volume-check", "populate-volumes", "apfs-role-audit", "plan-data-role", "build-role-helper", "maintenance-candidate", "finalize-maintenance", "boot-maintenance-candidate", "boot-disk-candidate", "apply-data-role", "prepare-data", "prepare-preboot", "audit-boot-lineage", "stage-device-fixes", "stage-boot-overlays", "fetch-ticket", "stage-boot-source"],
    )
    parser.add_argument("--firmware-dir", "--source", dest="source", type=Path, help="官方 IPSW 所在目录")
    parser.add_argument("--existing-bundle", type=Path, help="adopt 时导入的已有启动包目录")
    parser.add_argument("--staging-dir", type=Path, help="已制作的兼容组件与资产目录")
    parser.add_argument("--ssh-key", type=Path, help="维护环境 SSH 私钥")
    parser.add_argument("--ramdisk-boot", type=Path, help="已制作的维护环境 boot.sh")
    parser.add_argument("--runtime-source", type=Path, help="四个兼容库源码所在目录")
    parser.add_argument("--components-source", type=Path, help="四个 .orig 系统组件所在目录")
    parser.add_argument("--components-root", type=Path, help="含四个系统组件原件的已挂载系统根目录")
    parser.add_argument("--ipad-root", type=Path, help="已挂载的 iPad A12 26.0.1 系统根目录")
    parser.add_argument("--stage-output", type=Path, help="A12 数据资产暂存目录")
    parser.add_argument("--ipsw-tool", type=Path, help="本地 ipsw 可执行文件")
    parser.add_argument("--image", choices=image_extract.IMAGE_TYPES, default="ipad-os", help="需要提取的 OS 镜像")
    parser.add_argument("--image-output", type=Path, help="提取和解密镜像的工作目录")
    parser.add_argument("--image-path", type=Path, help="已提取的 iPad OS DMG，可复用以跳过提取")
    parser.add_argument("--img4-tool", type=Path, help="本地 img4 可执行文件")
    parser.add_argument("--ticket", type=Path, help="与现有启动包相同的本地设备 IM4M 票据")
    parser.add_argument("--maintenance-ticket", type=Path, help="维护候选使用的本地设备 IM4M 票据")
    parser.add_argument("--fresh-ticket", action="store_true", help="允许为同一 XR 的新 nonce 重新封装全部容器")
    parser.add_argument("--main-image", type=Path, help="iPhone 11 主系统 DMG")
    parser.add_argument("--sys-image", type=Path, help="iPad A12 SystemOS Cryptex DMG")
    parser.add_argument("--app-image", type=Path, help="iPhone 11 AppOS Cryptex DMG")
    parser.add_argument("--block-file", type=Path, action="append", help="只读审计本地 APFS 卷超级块备份，可重复指定")
    parser.add_argument("--native-data-block", type=Path, help="原生 Data 卷 4 KiB 超级块本地备份")
    parser.add_argument("--xr26-data-block", type=Path, help="XR26-Data 卷 4 KiB 超级块本地备份")
    parser.add_argument("--live-role", action="store_true", help="plan-data-role 通过维护 SSH 只读扫描实时 APFS 块")
    parser.add_argument("--device-source", type=Path, help="维护工具 C 源码与 entitlements 所在目录")
    parser.add_argument("--maintenance-bundle", type=Path, help="已有维护 ramdisk 包目录")
    parser.add_argument("--loader", type=Path, help="本地 usbliter8ctl 启动工具路径")
    parser.add_argument("--irecovery-tool", type=Path, help="本地 irecovery 可执行文件路径")
    parser.add_argument("--tsschecker", type=Path, help="本地 tsschecker 可执行文件路径")
    parser.add_argument("--fetch-ticket", action="store_true", help="make-custom 时从当前 pwned DFU 获取设备票据")
    parser.add_argument("--apfs-raw", action="store_true", help="volume-check 时通过维护环境原始块读取卷角色")
    parser.add_argument("--use-built", action="store_true", help="trustcache 使用本工具新构建的八个组件")
    parser.add_argument("--force", action="store_true", help="verify 时忽略缓存")
    parser.add_argument("--execute", action="store_true", help="实际执行设备写入或引导（默认 dry-run）")
    parser.add_argument("--maintenance-ready", action="store_true", help="flash 时设备已在新维护环境，通过 SSH 续跑")
    parser.add_argument("--boot-after-install", action="store_true", help="flash 写入后等待用户重新进入 pwned DFU 并尝试磁盘引导")
    parser.add_argument("--serial", type=str, default="/dev/cu.usbserial-A507BMX4", help="DCSD 串口设备路径")
    parser.add_argument("--capture-serial", action="store_true", help="在新引导入口中记录可选 DCSD 串口日志")
    args = parser.parse_args(argv)
    sibling = Path.cwd().parent / "XR-iOS26"
    source = args.source or (sibling if sibling.is_dir() else Path.cwd())
    menu = args.action == "menu"
    actions = {
        "m": "make-custom", "f": "flash",
        "1": "env", "2": "configure", "3": "prepare", "4": "ramdisk",
        "5": "install", "6": "boot", "7": "adopt", "8": "verify", "9": "build-runtime", "10": "stage-assets", "11": "device", "12": "trustcache", "13": "build-components", "14": "extract-image", "15": "prepare-offline", "16": "boot-candidate", "17": "finalize-candidate", "18": "system-plan", "19": "volume-check", "20": "populate-volumes", "21": "apfs-role-audit", "22": "plan-data-role", "23": "build-role-helper", "24": "maintenance-candidate", "25": "finalize-maintenance", "26": "boot-maintenance-candidate", "27": "boot-disk-candidate", "28": "apply-data-role", "29": "prepare-data", "30": "prepare-preboot", "31": "audit-boot-lineage", "32": "stage-device-fixes", "33": "stage-boot-overlays", "34": "fetch-ticket", "35": "stage-boot-source",
    }
    log = logging.getLogger("xr26")
    while True:
        try:
            action = args.action
            if menu:
                print(MENU)
                choice = input("选择 > ").strip().lower()
                if choice == "0":
                    return 0
                if choice == "a":
                    print(ADVANCED_MENU)
                    choice = input("高级步骤 > ").strip().lower()
                    if choice == "0":
                        continue
                if choice not in actions:
                    print("请选择 M、F、1、2、8，或进入 A 高级步骤")
                    continue
                action = actions[choice]

            if action == "configure":
                configure(CONFIG, source.expanduser())
            elif action == "stage-boot-source":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("请先配置三份官方 IPSW")
                result = source_boot.stage(cfg, Path(cfg["workspace"]) / "xr26-inspector/stock-boot-inputs",
                    args.img4_tool or Path(_which("img4")), force=args.force)
                count = sum(len(item["components"]) for item in result["roles"].values())
                print(f"已从三份 IPSW 提取并验证 {count} 个原始启动组件；兼容启动链变换仍待构建。")
            elif action == "fetch-ticket":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("请先配置 XR 官方 IPSW")
                result = ticket_fetch.fetch(cfg, args.irecovery_tool or Path(_which("irecovery")),
                    args.tsschecker or Path(_which("tsschecker")),
                    Path(cfg["workspace"]) / "xr26-inspector" / "private-tickets", force=args.force)
                print(f"当前 XR 票据已保存到本地工作区: {result['ticket']}，复用={result['reused']}")
            elif action in ("make-custom", "full"):
                cfg = settings(CONFIG)
                if args.source:
                    discovered = discover(source.expanduser())
                    if len(discovered) != len(TARGETS):
                        raise ValueError("固件目录必须恰好识别三种目标 IPSW")
                    cfg = {**cfg, **discovered, "workspace": cfg.get("workspace", str(source.expanduser().resolve()))}
                    save(CONFIG, cfg)
                if not cfg:
                    raise ValueError("请先选择菜单 2 或运行 configure")
                log = setup(Path(cfg["workspace"]) / "xr26-inspector")
                local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                if not local_ipsw.is_file():
                    local_ipsw = Path(cfg["xr"]).expanduser().resolve().parent / "work/tools/ipsw/ipsw"
                img4 = args.img4_tool or Path(_which("img4"))
                if menu:
                    local_ipsw = menu_tool_path("ipsw", local_ipsw)
                    img4 = menu_tool_path("img4", img4)
                if args.ipsw_tool and not local_ipsw.is_file():
                    raise FileNotFoundError(f"make-custom 缺少指定的 ipsw 工具: {local_ipsw}")
                if args.img4_tool and not img4.is_file():
                    raise FileNotFoundError(f"make-custom 缺少指定的 img4 工具: {img4}")
                try:
                    disk_bundle = args.existing_bundle or boot.resolve_boot_script(cfg).parent
                except FileNotFoundError:
                    disk_bundle = None
                maintenance = args.maintenance_bundle or (Path(cfg["xr"]).expanduser().resolve().parent /
                    "artifacts/ram-tests/xr26-role-maintenance-v12k")
                if not maintenance.is_dir():
                    if args.maintenance_bundle:
                        raise FileNotFoundError(maintenance)
                    maintenance = None
                if args.existing_bundle:
                    boot.validate_bundle(disk_bundle)
                if maintenance and args.maintenance_bundle:
                    boot.validate_bundle(maintenance)
                images = {kind: path for kind, path in (("ipad-os", args.image_path),
                          ("phone-os", args.main_image), ("ipad-system", args.sys_image),
                          ("phone-app", args.app_image)) if path}
                if len(images) < 4 and not local_ipsw.is_file():
                    raise FileNotFoundError("镜像提取需要本地 ipsw 工具，请使用 --ipsw-tool")
                selected_ticket = args.ticket
                selected_maintenance_ticket = args.maintenance_ticket
                fetch_now = args.fetch_ticket
                if menu and not fetch_now and not selected_ticket:
                    mode = input("票据: 1 当前 pwned DFU 获取，2 选择本地 IM4M，3 暂不封装 [3] > ").strip() or "3"
                    if mode == "1":
                        fetch_now = True
                    elif mode == "2":
                        selected_ticket = ask_path("请选择当前 XR 的 IM4M 票据")
                        selected_maintenance_ticket = selected_ticket
                    elif mode != "3":
                        raise ValueError("请选择票据模式 1、2 或 3")
                if fetch_now:
                    irecovery_tool = args.irecovery_tool or Path(_which("irecovery"))
                    tss_tool = args.tsschecker or Path(_which("tsschecker"))
                    if menu:
                        irecovery_tool = menu_tool_path("irecovery", irecovery_tool)
                        tss_tool = menu_tool_path("tsschecker", tss_tool)
                    ticket_result = ticket_fetch.fetch(cfg, irecovery_tool, tss_tool,
                        Path(cfg["workspace"]) / "xr26-inspector" / "private-tickets", force=args.force)
                    selected_ticket = selected_maintenance_ticket = Path(ticket_result["ticket"])
                private_key = ssh_private_key_path(cfg, args.ssh_key)
                if menu:
                    private_key = menu_tool_path("SSH 私钥", private_key)
                result = workflow.make_custom(cfg, log, source_dir=args.runtime_source or runtime_sources(),
                    device_source=args.device_source or role_helper_build.default_sources(),
                    ipsw_tool=local_ipsw, img4_tool=img4 if img4.is_file() else None, disk_bundle=disk_bundle,
                    maintenance_bundle=maintenance, ticket=selected_ticket,
                    maintenance_ticket=selected_maintenance_ticket, image_paths=images, force=args.force,
                    ssh_payload=(Path(__file__).resolve().parents[2] / "vendor/ssh-minimal.tar.gz"),
                    ssh_public_key=ssh_public_key_path(cfg, private_key))
                boot_status = ("已完成票据封装" if result["boot_candidates_ready"] else
                               "原始启动包已构建，仍需当前设备票据封装" if result.get("source_bootchain") else
                               "缺少启动包构建输入")
                print(f"本地内容已构建: {result['runtime_files']} 个兼容库、{result['component_files']} 个系统组件、{result['assets']} 个 A12 资产。启动候选: {boot_status}。")
                if action == "full":
                    key = ssh_private_key_path(cfg, args.ssh_key)
                    state = workflow.flash(cfg, loader=args.loader or Path(_which("usbliter8ctl")),
                        irecovery=args.irecovery_tool or Path(_which("irecovery")), ssh_key=key,
                        execute=args.execute, maintenance_ready=args.maintenance_ready,
                        serial=Path(args.serial) if args.capture_serial else None)
                    print(f"完整流程 {'设备安装阶段完成' if args.execute else 'dry-run 通过'}，待部署 {state['planned_files']} 个文件。启动结果仍需设备验证。")
            elif action == "flash":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("请先运行 make-custom")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("确认要按已生成的候选包执行设备安装？"))
                loader = args.loader or Path(_which("usbliter8ctl"))
                irecovery = args.irecovery_tool or Path(_which("irecovery"))
                if menu and do_exec:
                    key = menu_tool_path("SSH 私钥", key)
                    if not args.maintenance_ready:
                        loader = menu_tool_path("usbliter8ctl", loader)
                        irecovery = menu_tool_path("irecovery", irecovery)
                fetch_for_flash = args.fetch_ticket or (menu and do_exec and not args.maintenance_ready
                    and ask_yes("从当前 pwned DFU 重新获取匹配 nonce 的票据？"))
                if do_exec and fetch_for_flash and not args.maintenance_ready:
                    root = Path(cfg["workspace"]) / "xr26-inspector"
                    manifest = load(root / "make-custom.json")
                    if manifest.get("boot_candidates_ready") is not True:
                        raise ValueError("启动候选不完整，请先运行 make-custom")
                    sources = manifest.get("source_bundles") or {}
                    source_bundle = Path(sources["maintenance"])
                    img4 = args.img4_tool or Path(_which("img4"))
                    if menu:
                        img4 = menu_tool_path("img4", img4)
                    if not img4.is_file():
                        raise FileNotFoundError("重新封装票据需要本地 img4 工具")
                    irecovery_tool = irecovery
                    tss_tool = args.tsschecker or Path(_which("tsschecker"))
                    if menu:
                        irecovery_tool = menu_tool_path("irecovery", irecovery_tool)
                        tss_tool = menu_tool_path("tsschecker", tss_tool)
                    fresh = ticket_fetch.fetch(cfg, irecovery_tool, tss_tool, root / "private-tickets")
                    chain = manifest.get("source_bootchain") or {}
                    if chain.get("source_only") or chain.get("disk_raw"):
                        bootchain_build.finalize_source_bundle(Path(chain["maintenance_raw"]),
                            root / "maintenance-candidate-v12o", Path(fresh["ticket"]), img4,
                            role="maintenance")
                    else:
                        ticketed_candidate.finalize_with_ticket(source_bundle,
                            root / "maintenance-candidate-v12o", Path(fresh["ticket"]), img4, allow_fresh=True)
                state = workflow.flash(cfg, loader=loader,
                    irecovery=irecovery, ssh_key=key,
                    execute=do_exec, maintenance_ready=args.maintenance_ready,
                    serial=Path(args.serial) if args.capture_serial else None)
                if do_exec:
                    print(f"设备安装阶段已完成: {state['completed']}。设备重启后仍需 pwned DFU 和匹配当前 nonce 的磁盘启动票据。")
                    boot_now = args.boot_after_install or (menu and ask_yes("设备重新进入 pwned DFU 后，是否现在尝试磁盘引导？"))
                    if boot_now:
                        input("请把 XR 置于 pwned DFU，完成后按回车继续 > ")
                        candidate = Path(cfg["workspace"]) / "xr26-inspector" / "boot-candidate-v59"
                        if fetch_for_flash:
                            root = Path(cfg["workspace"]) / "xr26-inspector"
                            sources = load(root / "make-custom.json").get("source_bundles") or {}
                            source_bundle = Path(sources["disk"])
                            img4 = args.img4_tool or Path(_which("img4"))
                            if menu:
                                img4 = menu_tool_path("img4", img4)
                            if not img4.is_file():
                                raise FileNotFoundError("重新封装票据需要本地 img4 工具")
                            tss_tool = args.tsschecker or Path(_which("tsschecker"))
                            if menu:
                                tss_tool = menu_tool_path("tsschecker", tss_tool)
                            fresh = ticket_fetch.fetch(cfg, irecovery, tss_tool, root / "private-tickets")
                            chain = load(root / "make-custom.json").get("source_bootchain") or {}
                            if chain.get("disk_raw"):
                                bootchain_build.finalize_source_bundle(Path(chain["disk_raw"]), candidate,
                                    Path(fresh["ticket"]), img4, role="disk")
                            else:
                                ticketed_candidate.finalize_with_ticket(source_bundle,
                                    candidate, Path(fresh["ticket"]), img4, allow_fresh=True)
                        result = boot_transport.boot_disk(candidate,
                            loader, irecovery, execute=True,
                            serial=Path(args.serial) if args.capture_serial else None,
                            log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/disk")
                        print(f"磁盘镜像上传完成，系统启动结果仍需实机确认: {result['boot_result']}")
                else:
                    print(f"设备安装 dry-run 通过: {state['planned_files']} 个待部署文件，阶段 {state['steps']}。没有设备写入。")
            elif action == "env":
                for key, value in check(Path(settings(CONFIG).get("workspace", HOME))).items():
                    print(f"{key:14} {value}")
            elif action == "device":
                result = device_check.inspect()
                cfg = settings(CONFIG)
                if cfg:
                    save(Path(cfg["workspace"]) / "xr26-inspector" / "device-baseline.json", result)
                for key, value in result.items():
                    print(f"{key:14} {value}")
                if not result["ready"]:
                    raise ValueError(result["reason"])
            elif action == "trustcache":
                cfg = settings(CONFIG)
                bundle = boot.resolve_boot_script(cfg, args.existing_bundle).parent
                stage = args.staging_dir or firmware_folder(cfg) / "work/tccd-debug"
                ipsw_path = args.ipsw_tool or Path(_which("ipsw"))
                img4_path = args.img4_tool or Path(_which("img4"))
                names = ("l8keychain.dylib", "securityd.patched", "xra1n_coreauth.dylib",
                         "coreauthd.patched", "xra1n_poster.dylib", "PosterBoard.patched",
                         "xrcam.dylib", "cameracaptured.patched")
                binaries = (built_binary_sources(cfg) if args.use_built else {name: stage / name for name in names})
                result = trustcache.build_candidate(bundle / "RestoreTrustCache.bin",
                    binaries,
                    Path(cfg["workspace"]) / "xr26-inspector" / ("trustcache-built-candidate" if args.use_built else "trustcache-candidate"),
                    ipsw_path, img4_path, force=args.force)
                print(f"候选 TrustCache 已校验，新增 {len(result['added'])} 项，复用={result['reused']}。尚未生成启动包。")
            elif action == "boot-candidate":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                source_bundle = boot.resolve_boot_script(cfg, args.existing_bundle).parent
                result = boot_candidate.create_candidate(source_bundle,
                    root / "trustcache-built-candidate", root / "boot-candidate-v59",
                    built_binary_sources(cfg))
                print(f"已组装 {len(result['files'])} 个离线候选文件。未封装设备票据，也没有可执行 boot.sh。")
            elif action == "finalize-candidate":
                cfg = settings(CONFIG)
                if not args.ticket:
                    raise ValueError("需要 --ticket 指定本地 IM4M 票据")
                img4 = args.img4_tool or Path(_which("img4"))
                root = Path(cfg["workspace"]) / "xr26-inspector"
                source_bundle = boot.resolve_boot_script(cfg, args.existing_bundle).parent
                result = ticketed_candidate.finalize_with_ticket(source_bundle,
                    root / "boot-candidate-v59", args.ticket, img4, allow_fresh=args.fresh_ticket)
                print(f"已离线核对 {len(result['files'])} 个票据容器。当前设备 nonce 与启动结果仍未验证。")
            elif action in ("system-plan", "populate-volumes"):
                cfg = settings(CONFIG)
                image_root = args.image_output or Path(cfg["workspace"]) / "xr26-inspector" / "images"
                images = {"phone-os": args.main_image or image_root / "phone-os/043-93104-010.dmg",
                          "ipad-system": args.sys_image or image_root / "ipad-system/043-93415-010.dmg",
                          "phone-app": args.app_image or image_root / "phone-app/043-93709-010.dmg"}
                report = Path(cfg["workspace"]) / "xr26-inspector" / "system-plan.json"
                result = system_plan.plan_images(cfg, images, report)
                print(f"三份镜像与所选 IPSW 清单匹配，总计 {sum(item['bytes'] for item in result['target_volumes'].values()):,} 字节。设备卷布局尚未验证。")
                if action == "populate-volumes":
                    do_exec = args.execute or (menu and ask_yes("确认已进入维护环境，并创建或填充三个独立 XR26 卷？"))
                    if do_exec:
                        print("实验性首阶段安装。仅创建或填充三个 XR26 卷；当前代码尚无实机执行记录，也不处理 Preboot、Data 角色或引导包。")
                        key = ssh_private_key_path(cfg, args.ssh_key)
                        with system_deploy.USBRemote(key) as remote:
                            deployed = system_deploy.populate(result, remote)
                        save(Path(cfg["workspace"]) / "xr26-inspector" / "system-populate-result.json", deployed)
                        print(f"独立卷填充完成: {deployed['completed']}。尚未修改原生 Preboot 或 Data 角色，也未引导系统。")
            elif action == "volume-check":
                cfg = settings(CONFIG)
                key = ssh_private_key_path(cfg, args.ssh_key)
                result = volume_check.inspect(key, raw_roles=args.apfs_raw)
                save(Path(cfg["workspace"]) / "xr26-inspector" / "volume-check.json", result)
                print(f"设备卷布局检查 {'通过' if result['layout_valid'] else '失败'}，XR26 卷: {result['target_volumes']}")
                if not result["layout_valid"]:
                    raise ValueError("; ".join(result["issues"]))
            elif action == "apfs-role-audit":
                paths = args.block_file or [ask_path("本地 APFS 超级块备份文件")]
                records = [apfs_role.inspect_file(path) for path in paths]
                cfg = settings(CONFIG)
                if cfg:
                    save(Path(cfg["workspace"]) / "xr26-inspector" / "apfs-role-audit.json",
                         {"read_only": True, "blocks": records})
                for record in records:
                    print(f"{record['name']}: role=0x{record['role']:x}, unencrypted={record['unencrypted']}, checksum_valid=True")
            elif action == "plan-data-role":
                cfg = settings(CONFIG)
                if args.live_role:
                    key = ssh_private_key_path(cfg, args.ssh_key)
                    output = Path(cfg["workspace"]) / "xr26-inspector" / "live-role-plan"
                    with system_deploy.USBRemote(key) as remote:
                        result = role_plan.plan_live(remote.read_block, output)
                    print(f"实时 APFS 只读计划已保存 {output}，已应用={result.get('already_applied', False)}。没有设备写入。")
                else:
                    if not args.native_data_block or not args.xr26_data_block:
                        raise ValueError("请指定 --native-data-block 和 --xr26-data-block")
                    report = Path(cfg["workspace"]) / "xr26-inspector" / "data-role-plan.json"
                    result = role_plan.plan_files(args.native_data_block, args.xr26_data_block, report)
                    print(f"离线计划已保存 {report}。写入顺序: {result['write_order']}。没有设备写入。")
            elif action == "build-role-helper":
                cfg = settings(CONFIG)
                result = role_helper_build.build_helper(args.device_source or role_helper_build.default_sources(),
                    Path(cfg["workspace"]) / "xr26-inspector" / "role-helper", force=args.force)
                print(f"维护工具已编译或复用，arm64={result['arch']}，复用={result['reused']}。尚未装入 ramdisk。")
            elif action == "maintenance-candidate":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                helper = root / "role-helper/xr26_roleblock"
                built = load(root / "role-helper/build.json")
                if not helper.is_file() or built.get("sha256") != sha256(helper):
                    raise ValueError("维护工具与构建报告不匹配，请先运行 build-role-helper")
                source_bundle = args.maintenance_bundle or firmware_folder(cfg) / "artifacts/ram-tests/xr26-role-maintenance-v12k"
                ipsw_tool = args.ipsw_tool or Path(_which("ipsw"))
                if not ipsw_tool.is_file():
                    ipsw_tool = firmware_folder(cfg) / "work/tools/ipsw/ipsw"
                img4_tool = args.img4_tool or Path(_which("img4"))
                result = maintenance_candidate.build_candidate(source_bundle, helper,
                    root / "maintenance-candidate-v12o", ipsw_tool, img4_tool)
                print(f"维护候选包已离线校验 {len(result['files'])} 个文件，复用={result['reused']}。仍未封票据或引导。")
            elif action == "finalize-maintenance":
                if not (args.ticket or args.maintenance_ticket):
                    raise ValueError("需要 --maintenance-ticket 或 --ticket 指定本地 IM4M")
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                source_bundle = args.maintenance_bundle or firmware_folder(cfg) / "artifacts/ram-tests/xr26-role-maintenance-v12k"
                img4_tool = args.img4_tool or Path(_which("img4"))
                result = ticketed_candidate.finalize_with_ticket(source_bundle,
                    root / "maintenance-candidate-v12o", args.maintenance_ticket or args.ticket,
                    img4_tool, allow_fresh=args.fresh_ticket)
                print(f"维护候选已离线核对 {len(result['files'])} 个票据容器。当前 nonce 与启动结果仍未验证。")
            elif action == "boot-maintenance-candidate":
                cfg = settings(CONFIG)
                candidate = Path(cfg["workspace"]) / "xr26-inspector" / "maintenance-candidate-v12o"
                do_exec = args.execute or (menu and ask_yes("确认设备已进入匹配票据的 pwned DFU，并上传维护候选 RAM 镜像？"))
                result = boot_transport.boot_maintenance(candidate,
                    args.loader or Path(_which("usbliter8ctl")),
                    args.irecovery_tool or Path(_which("irecovery")), execute=do_exec,
                    serial=Path(args.serial) if args.capture_serial else None,
                    log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/maintenance")
                print(f"维护候选 {'RAM 上传完成' if do_exec else '离线校验完成'}。设备启动结果: {result['boot_result']}")
            elif action == "boot-disk-candidate":
                cfg = settings(CONFIG)
                candidate = Path(cfg["workspace"]) / "xr26-inspector" / "boot-candidate-v59"
                do_exec = args.execute or (menu and ask_yes("确认已安装匹配的系统卷，且设备处于匹配票据的 pwned DFU？"))
                result = boot_transport.boot_disk(candidate,
                    args.loader or Path(_which("usbliter8ctl")),
                    args.irecovery_tool or Path(_which("irecovery")), execute=do_exec,
                    serial=Path(args.serial) if args.capture_serial else None,
                    log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/disk")
                print(f"磁盘启动候选 {'RAM 上传完成' if do_exec else '离线校验完成'}。系统启动结果: {result['boot_result']}")
            elif action == "apply-data-role":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                candidate = root / "maintenance-candidate-v12o"
                proof = boot_transport.validate_maintenance(candidate)
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("确认要在已验证的维护环境中修改两个 Data 卷角色？"))
                with system_deploy.USBRemote(key) as remote:
                    result = role_apply.apply(remote, root / "live-role-plan", proof["target"]["ECID"], execute=do_exec)
                print(f"Data 角色 {'写入并回读完成' if result['device_write_performed'] else '只读计划完成'}。结果记录在 live-role-plan。")
            elif action == "prepare-data":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("确认创建或填充 XR26-Data 卷？"))
                with system_deploy.USBRemote(key) as remote:
                    result = data_prepare.prepare(remote, proof["target"]["ECID"], execute=do_exec)
                save(root / "data-prepare-result.json", result)
                print(f"XR26-Data {'填充完成' if result.get('data_seeded') else '只读检查完成'}。尚未更改 Data 角色。")
            elif action == "prepare-preboot":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("确认从已填充的 XR26 卷更新原生 Preboot？"))
                with system_deploy.USBRemote(key) as remote:
                    result = preboot_prepare.prepare(remote, proof["target"]["ECID"], execute=do_exec)
                save(root / "preboot-prepare-result.json", result)
                print(f"Preboot {'准备完成' if result.get('preboot_ready') else '只读检查完成'}。结果保存在工作目录。")
            elif action == "audit-boot-lineage":
                cfg = settings(CONFIG)
                source_bundle = args.existing_bundle or boot.resolve_boot_script(cfg).parent
                report = Path(cfg["workspace"]) / "xr26-inspector" / "boot-lineage.json"
                result = boot_lineage.trace(source_bundle, report)
                print(f"启动包来源链包含 {result['stage_count']} 个阶段，基础包 {result['base']}。报告: {report}")
            elif action == "stage-device-fixes":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("确认安装 XR 相机/ISP 资源并初始化软件 Keychain？"))
                with system_deploy.USBRemote(key) as remote:
                    result = device_fixes.stage(remote, proof["target"]["ECID"], execute=do_exec)
                save(root / "device-fixes-result.json", result)
                print(f"XR 资源 {'已写入并回读' if result['device_write_performed'] else '只读检查完成'}。")
            elif action == "stage-boot-overlays":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                overlays = workflow.overlay_inputs(root)
                missing = trustcache.missing_cdhashes(root / "boot-candidate-v59/RestoreTrustCache.bin", overlays)
                if missing:
                    raise ValueError(f"启动 TrustCache 缺少早期启动产物: {missing}")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("确认安装早期启动包装器与 XR 无线固件？"))
                with system_deploy.USBRemote(key) as remote:
                    result = boot_overlays.stage(remote, proof["target"]["ECID"], overlays, execute=do_exec)
                save(root / "boot-overlays-result.json", result)
                print(f"早期启动产物 {'已写入并回读' if result['device_write_performed'] else '只读检查完成'}。")
            elif action == "adopt":
                target = args.existing_bundle or ask_path("已有启动包目录 (包含 boot.sh)")
                adopt_bundle(CONFIG, target)
            elif action == "ramdisk":
                cfg = settings(CONFIG)
                do_exec = args.execute or (menu and ask_yes("确认设备已进入 pwned DFU 并实际引导源构建 SSH Ramdisk？"))
                candidate = Path(cfg["workspace"]) / "xr26-inspector" / "maintenance-candidate-v12o"
                if not args.ramdisk_boot and (candidate / "candidate.json").is_file():
                    result = boot_transport.boot_maintenance(candidate,
                        args.loader or Path(_which("usbliter8ctl")),
                        args.irecovery_tool or Path(_which("irecovery")), execute=do_exec,
                        serial=Path(args.serial) if args.capture_serial else None,
                        log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/maintenance")
                    print(f"源构建维护候选 {'上传完成' if do_exec else '离线校验完成'}，启动结果: {result['boot_result']}")
                else:
                    ramdisk_script = args.ramdisk_boot or firmware_folder(cfg) / "artifacts/ram-tests/xr26-role-maintenance-v12k/boot.sh"
                    rc = ramdisk_deploy.boot_ssh_ramdisk(boot_sh=ramdisk_script,
                                                        serial=args.serial if do_exec else None, execute=do_exec)
                    print(f"Ramdisk 引导返回码: {rc}")
            elif action == "install":
                cfg = settings(CONFIG)
                boot_sh = boot.resolve_boot_script(cfg, args.existing_bundle)
                trustcache_bin = boot_sh.parent / "RestoreTrustCache.bin"
                root = firmware_folder(cfg) if not args.ssh_key else None
                stage = args.staging_dir or (root / "work/tccd-debug" if root else Path(cfg["workspace"]))
                key = ssh_private_key_path(cfg, args.ssh_key)
                built_root = Path(cfg["workspace"]) / "xr26-inspector"
                overrides = built_binary_sources(cfg) if args.use_built else None
                stages = (built_root / "h11_stage",) if args.use_built else None
                preview = ramdisk_deploy.deploy_fixes(tccd_dir=stage, ssh_key=key, dry_run=True,
                                                      trustcache_bin=trustcache_bin,
                                                      binary_overrides=overrides, stage_dirs=stages)
                print(f"待写入检查: 二进制/动态库={preview['binaries_ready']}, A12 资产={preview['stage_assets_ready']}, 总计={preview['total_files']} 文件")
                if not preview["complete"]:
                    raise ValueError(f"部署输入不完整。缺失 {len(preview['missing'])} 项，其他问题 {len(preview['problems'])} 项。详情: {preview['missing'] + preview['problems']}")
                do_exec = args.execute or (menu and ask_yes("确认已进入 v12k SSH Ramdisk 并开始写入 disk1s9？"))
                if do_exec:
                    res = ramdisk_deploy.deploy_fixes(tccd_dir=stage, ssh_key=key, dry_run=False,
                                                      trustcache_bin=trustcache_bin,
                                                      binary_overrides=overrides, stage_dirs=stages)
                    print(f"写入完成: {res}")
            elif action == "boot":
                cfg = settings(CONFIG)
                do_exec = args.execute or (menu and ask_yes("确认设备已进入 pwned DFU 并实际引导 iOS 26.0.1？"))
                candidate = Path(cfg["workspace"]) / "xr26-inspector" / "boot-candidate-v59"
                if not args.existing_bundle and (candidate / "candidate.json").is_file():
                    result = boot_transport.boot_disk(candidate,
                        args.loader or Path(_which("usbliter8ctl")),
                        args.irecovery_tool or Path(_which("irecovery")), execute=do_exec,
                        serial=Path(args.serial) if args.capture_serial else None,
                        log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/disk")
                    print(f"源构建磁盘候选 {'上传完成' if do_exec else '离线校验完成'}，启动结果: {result['boot_result']}")
                else:
                    boot_sh = boot.resolve_boot_script(cfg, args.existing_bundle)
                    print(f"使用启动包: {boot_sh}")
                    rc = boot.boot_ios26(boot_sh=boot_sh, serial=args.serial if do_exec else None, execute=do_exec)
                    print(f"启动返回码: {rc}")
            elif action in ("prepare", "verify", "build-runtime", "stage-assets", "build-components", "extract-image", "prepare-offline"):
                config = settings(CONFIG)
                if not config and args.source:
                    discovered = discover(source.expanduser())
                    if len(discovered) == len(TARGETS):
                        config = {**discovered, "workspace": str(source.expanduser())}
                        save(CONFIG, config)
                if not config:
                    raise ValueError("请先选择菜单 2 或运行 `./xr26.sh configure`")
                log = setup(Path(config["workspace"]) / "xr26-inspector")
                verified = audit(config, log, full=True, force=args.force)
                if action == "extract-image":
                    local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                    if not local_ipsw.is_file():
                        local_ipsw = firmware_folder(config) / "work/tools/ipsw/ipsw"
                    output = args.image_output or Path(config["workspace"]) / "xr26-inspector" / "images"
                    extracted = image_extract.extract_image(args.image, config, output, local_ipsw, force=args.force)
                    print(f"镜像已提取并与 IPSW 清单校验: {extracted['image']}，复用={extracted['reused']}")
                if action in ("prepare", "build-runtime", "prepare-offline"):
                    source_dir = args.runtime_source or runtime_sources()
                    built = runtime_build.build_runtime(source_dir,
                            Path(config["workspace"]) / "xr26-inspector" / "runtime",
                            ipsw_hashes={key: item["sha256"] for key, item in verified.items()}, force=args.force)
                    print(f"已编译或复用 {len(built['files'])} 个 arm64e 兼容库。")
                if action == "prepare-offline":
                    helper = role_helper_build.build_helper(args.device_source or role_helper_build.default_sources(),
                        Path(config["workspace"]) / "xr26-inspector" / "role-helper", force=args.force)
                    print(f"维护工具已编译或复用，复用={helper['reused']}。尚未装入 ramdisk。")
                    if args.image_path:
                        image_path = args.image_path
                    else:
                        local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                        if not local_ipsw.is_file():
                            local_ipsw = firmware_folder(config) / "work/tools/ipsw/ipsw"
                        extracted = image_extract.extract_image("ipad-os", config,
                            args.image_output or Path(config["workspace"]) / "xr26-inspector" / "images",
                            local_ipsw, force=args.force)
                        image_path = Path(extracted["image"])
                    output_root = Path(config["workspace"]) / "xr26-inspector"
                    with image_mount.mounted_os(image_path, Path(config["ipad"])) as mounted:
                        components = components_build.build_components(mounted, output_root / "components",
                            mounted_root=True, ipsw_path=Path(config["ipad"]), force=args.force)
                        staged = asset_stage.stage_h11_assets(mounted, output_root / "h11_stage",
                            ipsw_path=Path(config["ipad"]))
                    print(f"离线准备完成: {len(components['files'])} 个重签组件、{staged['count']} 个 A12 数据资产。尚未生成启动包。")
                    if args.img4_tool:
                        local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                        if not local_ipsw.is_file():
                            local_ipsw = firmware_folder(config) / "work/tools/ipsw/ipsw"
                        bundle = boot.resolve_boot_script(config, args.existing_bundle).parent
                        candidate = trustcache.build_candidate(bundle / "RestoreTrustCache.bin",
                            built_binary_sources(config), output_root / "trustcache-built-candidate",
                            local_ipsw, args.img4_tool, force=args.force)
                        print(f"另已生成离线 TrustCache 候选，新增 {len(candidate['added'])} 项。")
                if action == "build-components" or ((args.components_source or args.components_root) and action == "prepare"):
                    if args.components_source and args.components_root:
                        raise ValueError("--components-source 与 --components-root 只能选择一个")
                    component_source = args.components_root or args.components_source or firmware_folder(config) / "work/tccd-debug"
                    built = components_build.build_components(component_source,
                        Path(config["workspace"]) / "xr26-inspector" / "components",
                        mounted_root=bool(args.components_root),
                        ipsw_path=Path(config["ipad"]) if args.components_root else None,
                        force=args.force)
                    print(f"已构建或复用 {len(built['files'])} 个重签组件。原件来源目录: {component_source}")
                if action == "stage-assets" or (args.ipad_root and action == "prepare"):
                    root = args.ipad_root or ask_path("已挂载的 iPad 系统根目录")
                    output = args.stage_output or Path(config["workspace"]) / "xr26-inspector" / "h11_stage"
                    staged = asset_stage.stage_h11_assets(root, output, ipsw_path=Path(config["ipad"]))
                    print(f"已从 {root} 暂存 {staged['count']} 个 A12 数据资产，并核对所选 iPad IPSW 清单。")
            if not menu:
                return 0
        except (KeyboardInterrupt, EOFError):
            print("\n已退出，已完成的步骤已保留。")
            return 130
        except Exception as exc:
            log.error("%s — %s", type(exc).__name__, exc)
            if not menu:
                return 1
