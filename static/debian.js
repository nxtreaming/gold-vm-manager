(() => {
  'use strict';

  const TOKEN_KEY = 'gold-vm-manager-token';
  const POLL_MS = 3000;
  const DEFAULT_TIMEOUT_MS = 30000;
  const STOPPING_HINT_MS = 15000;
  let lastData = null;
  let pollError = '';
  let busy = false;
  let refreshInFlight = null;
  let refreshSeq = 0;
  let navSig = '';
  let selectedDebian = null;
  let barSig = '';
  let listSig = '';
  let goldenRecoveryTimer = null;
  const cardSigs = new Map();
  const stoppingSince = new Map();
  let returnFocusKey = '';

  // Builder phase codes from debian_builder.py / debian_engine.py, in plain words.
  const PHASES = {
    queued: '正在排队',
    preparing_tools: '正在准备组件',
    compiling_engine: '正在编译虚拟机引擎',
    downloading_debian: '正在下载系统',
    extracting_disk: '正在解压系统盘',
    installing_desktop_claude: '正在安装桌面、浏览器和 Claude',
    importing_golden: '正在保存系统模板',
    cancelling: '正在取消',
    cancelled: '已取消',
    completed: '已完成',
    failed: '没有完成',
    interrupted: '被中断了',
  };

  // Backend error codes that have a clearer next step for the user.
  const ERROR_HINTS = {
    vpn_required: '这台电脑还没设置代理节点。可以先设置代理节点，或者离线启动。',
    gvproxy_missing: '运行环境缺少网络组件。点「高级 → 检查运行环境」修复后再试。',
    mihomo_missing: '运行环境缺少代理组件。点「高级 → 检查运行环境」修复后再试。',
    unknown_state: '这台电脑状态异常，已暂时锁定。请复制错误信息发给开发者。',
    orphaned_state: '这台电脑存在残留进程，请先点击「强制停止残留进程」清理。',
    fake_ip_dns_detected: '本机代理/TUN 开启了 Fake-IP。请点「重新准备」，填入代理软件的 HTTP 端口（如 7897 / 7890）后再开始。',
    proxy_preflight_failed: '本机代理端口测试未通过。请确认代理软件已启动，且填的是 HTTP/混合端口（不是 SOCKS 端口）。',
    proxy_port_not_listening: '该本地端口未监听或连接被拒绝。请确认代理软件已开启，并在其设置中查看正确的本地 HTTP/混合端口号。',
    proxy_not_http_protocol: '端口已监听，但它不是 HTTP 代理协议（很可能是 SOCKS5 端口，如 1082）。请改填代理软件的 HTTP 或混合端口（如 7897 / 7890 / 1087）。',
    proxy_connect_timeout: '连接本地代理端口超时。请检查本机防火墙或代理软件监听设置。',
    proxy_response_timeout: '端口已监听，但 12 秒内未返回 HTTP 代理响应（疑似填成了 SOCKS5 端口或代理卡死）。请改填 HTTP/混合端口或重启代理软件。',
    proxy_http_rejected: '本地 HTTP 代理拒绝了 CONNECT 请求。请检查代理认证设置、代理端口类型或切换可用节点后重试。',
    golden_build_timeout: '下载或安装耗时超过上限。请点「重新准备」，填写本机代理软件的 HTTP 端口（如 7897 / 7890）或选择国内镜像源后重试。',
    golden_build_stalled: '准备过程长时间无网络或安装进展。请点「重新准备」，检查代理端口与节点连通性后重试。',
    debian_download_failed: 'Debian 13 系统镜像下载失败。请点「重新准备」，尝试切换国内镜像源（如中科大/南大）或填写代理端口后重试。',
    debian_disk_write_failed: '写入本地磁盘缓存失败，请检查本机剩余磁盘空间后重试。',
    headless_mode_no_desktop: '该虚拟机当前以无桌面后台模式运行，未启动图形桌面，无法打开桌面或查看 VNC 密码。',
    launcher_outdated: '当前内置启动器版本过旧，不支持所选的运行方式（无桌面后台模式或「仅宿主→客机」剪贴板）。请升级或重新安装应用组件；也可以先把剪贴板改为「关闭」或「双向」再启动。',
    insufficient_disk_space: '本地磁盘可用空间不足，无法继续下载或构建；可清理旧下载缓存或释放磁盘空间后重试。',
    build_in_progress: '已有母镜像准备或构建任务正在执行，请等待完成后再清理缓存。',
    rollback_target_invalid: '上一代系统模板没有通过完整性校验，未执行回退，当前模板保持不变。可在「高级 → 升级前检查」里查看原因。',
    invalid_export_dir: '导出位置不可用：不能是符号链接，也不能放在应用的私有数据目录里。',
    invalid_clipboard_setting: '剪贴板模式无效，请从「关闭 / 仅宿主→客机 / 双向」中选择。',
    maintenance_mode_active: '此虚拟机正在执行 Claude 原地升级，暂不可执行此操作。',
    upgrade_in_progress: '此虚拟机正在升级 Claude，请等待完成。',
    force_stop_unavailable: '当前阶段（创建备份或回滚中）暂不可强制停止，请稍候。',
    recovery_required: '检测到上次 Claude 升级未完成，请先点击卡片上的恢复/清理按钮处理后再启动。',
    backup_failed: '升级前磁盘备份失败，已中止升级（如存在未完成恢复点请按提示清理）。',
    host_disk_full: '宿主机磁盘剩余空间不足（需至少 1 GiB），已安全中止升级。',
    unsupported_disk_format: '当前磁盘格式不支持安全快照备份，无法执行原地升级。',
    rollback_failed: '自动回滚未完成，已保留原始恢复点并锁定启动，请先重试恢复。',
    backup_cleanup_failed: '事务已结束，但临时备份清理失败，请点击清理临时备份重试。',
  };

  const UPGRADE_PHASE_LABELS = {
    preparing_backup: '创建磁盘备份',
    booting: '正在启动维护环境',
    starting_proxy: '连接代理节点',
    checking: '检查系统与版本',
    upgrading_desktop: '更新桌面端',
    upgrading_cli: '更新命令行',
    verifying: '核验版本与健康',
    finishing: '正在安全关机',
    rolling_back: '正在回滚磁盘',
    cleanup_pending: '清理临时备份',
    recovery_required: '需要恢复事务',
  };

  const UPGRADE_ERROR_LABELS = {
    mihomo_failed: '客机代理未就绪或节点不可达',
    guest_disk_full: '虚拟机磁盘空间或 inode 不足',
    rootfs_readonly: '虚拟机系统盘处于只读状态',
    guest_prerequisite_missing: '旧模板缺少升级工具或架构不匹配',
    dpkg_preexisting_dirty: '虚拟机原有软件包状态异常，已停止以免扩大改动',
    gpg_fingerprint_mismatch: 'Anthropic 官方软件源签名指纹校验未通过',
    apt_source_conflict: '检测到软件源配置冲突或候选来源异常',
    apt_signature_failed: '官方软件源签名校验失败',
    desktop_upgrade_failed: 'Claude Desktop 下载或安装失败',
    dpkg_broken: '安装后软件包健康核验未通过',
    cli_upgrade_failed: 'Claude Code 命令行更新失败',
    serial_protocol_error: '维护通信协议校验未通过',
    serial_truncated: '维护通信日志触及上限被截断',
    upgrade_timeout: '升级超时未完成',
    shutdown_timeout: '升级后正常关机超时',
    upgrade_interrupted: '升级过程被中断',
    backup_failed: '升级前磁盘备份失败',
    rollback_failed: '自动回滚未完成，已保留原始恢复点',
    backup_cleanup_failed: '临时备份清理失败',
    recovery_required: '存在未完成的升级事务',
  };

  // PLAN_011: clipboard modes, strictest first. 'host_to_guest' = host may paste into the guest,
  // guest content never reaches the host clipboard (enforced by the host viewer and the guest).
  const CLIPBOARD_MODES = ['off', 'host_to_guest', 'bidirectional'];
  const CLIPBOARD_MODE_LABELS = {
    off: '关闭',
    host_to_guest: '仅宿主→客机',
    bidirectional: '双向',
  };
  const CLIPBOARD_SET_LABELS = {
    off: '已设为关闭',
    host_to_guest: '已设为仅宿主→客机',
    bidirectional: '已设为开启',
  };

  // Rollback blockers from debian_artifacts.validate_rollback_target (reason codes only).
  const ROLLBACK_BLOCKERS = {
    no_previous_generation: '没有可回退的上一代模板（首次准备或旧版目录布局）',
    current_pointer_invalid: '当前模板记录异常',
    current_pointer_changed: '检查期间模板发生了变化，请重新检查',
    target_quarantined: '上一代模板此前已被回退隔离，不能再次使用',
    target_unsafe_path: '上一代模板路径不安全（含链接）',
    target_missing: '上一代模板文件已不存在',
    template_unreadable: '上一代模板描述文件不可读',
    template_generation_mismatch: '上一代模板描述与目录不一致',
    template_os_mismatch: '上一代模板的系统类型不符',
    template_disk_format_mismatch: '上一代模板磁盘格式与当前引擎不符',
    template_schema_unsupported: '上一代模板格式版本不受当前应用支持',
    launcher_compat_unsupported: '上一代模板需要更新版本的启动器',
    efi_digest_missing: '上一代模板缺少启动变量校验值',
    efi_missing: '上一代模板的启动变量文件缺失',
    efi_digest_mismatch: '上一代模板的启动变量文件校验不一致',
    disk_missing: '上一代模板的磁盘文件缺失',
    disk_size_mismatch: '上一代模板的磁盘大小与记录不符',
    disk_too_small: '上一代模板的磁盘文件过小',
    qemu_missing: '缺少磁盘校验工具 qemu-img',
    qcow2_invalid: '上一代模板的磁盘镜像校验未通过',
    rollback_check_failed: '回退检查未能完成',
  };

  // Warning codes from debian_artifacts.debian_upgrade_preflight.
  const UPGRADE_WARNINGS = {
    golden_not_ready: '系统模板还没准备好',
    template_incompatible: '当前系统模板与本版本不兼容，建议重新准备运行环境',
    disk_space_tight: '磁盘空间偏紧，重新准备时可能不够用',
    insufficient_disk_space: '磁盘可用空间不足，暂时无法重新准备',
    disk_check_failed: '磁盘空间检查未能完成',
    build_in_progress: '已有准备或构建任务正在进行',
    prune_skipped_stale_staging: '有未完成的新建残留目录，旧模板暂不清理',
    vms_running: '有电脑正在运行或忙碌；回退和重新准备都不会改动它们已有的磁盘',
    qemu_img_missing: '缺少 qemu-img 磁盘工具',
    helper_missing: '虚拟机引擎未就绪',
  };

  // Check ids from DebianController.preflight_vm; messages themselves come from the server's
  // static table and are only ever rendered with textContent.
  const PREFLIGHT_LABELS = {
    vm_state: '运行状态',
    disk_space: '磁盘空间',
    vm_disk: '虚拟磁盘',
    disk_image: '磁盘镜像',
    backing: '模板磁盘',
    efi_vars: '启动变量',
    engine: '虚拟机引擎',
    gvproxy: '网络组件',
    golden: '系统模板',
    helper_signature: '引擎签名',
    vpn: '代理组件',
    viewer: '桌面查看器',
    shares: '共享文件夹',
    run_lock: '运行锁',
    vnc_port: '桌面端口',
    launcher: '启动器',
    clipboard: '剪贴板',
  };
  const PREFLIGHT_STATUS_LABELS = { ok: '通过', warn: '注意', fail: '未通过' };
  const SHARE_STATUS_LABELS = {
    ok: '正常',
    disabled: '已停用',
    invalid_config: '配置无效',
    symlink_rejected: '是符号链接，已拒绝',
    missing: '文件夹不见了',
    unreadable: '无法读取',
    not_directory: '不是文件夹',
  };

  const BUILD_PROXY_STORAGE_KEY = 'gold-debian-build-proxy-port';
  const BUILD_MIRROR_STORAGE_KEY = 'gold-debian-build-mirror';
  const DEBIAN_MIRROR_OPTIONS = [
    { value: 'official', label: '官方源（默认，deb.debian.org）' },
    { value: 'ustc', label: '中科大镜像（USTC · APT 与系统镜像均支持）' },
    { value: 'nju', label: '南京大学镜像（NJU · APT 与系统镜像均支持）' },
    { value: 'sjtu', label: '上海交大镜像（SJTU · APT 与系统镜像均支持）' },
    { value: 'tuna', label: '清华大学镜像（TUNA · APT 镜像，系统镜像经中科大/官方）' },
    { value: 'aliyun', label: '阿里云镜像（Aliyun · APT 镜像，系统镜像经中科大/官方）' },
  ];
  const DEBIAN_MIRROR_KEYS = new Set(DEBIAN_MIRROR_OPTIONS.map((o) => o.value));

  function savedBuildMirror() {
    try {
      const raw = window.localStorage?.getItem(BUILD_MIRROR_STORAGE_KEY) || '';
      return DEBIAN_MIRROR_KEYS.has(raw) ? raw : 'official';
    } catch {
      return 'official';
    }
  }

  function saveBuildMirror(mirror) {
    try {
      const key = DEBIAN_MIRROR_KEYS.has(mirror) ? mirror : 'official';
      window.localStorage?.setItem(BUILD_MIRROR_STORAGE_KEY, key);
    } catch {
      // Ignore storage failures in restricted webviews.
    }
  }

  function savedBuildProxyPort() {
    try {
      const raw = window.localStorage?.getItem(BUILD_PROXY_STORAGE_KEY) || '';
      const num = Number(raw);
      return Number.isInteger(num) && num >= 1024 && num <= 65535 ? String(num) : '';
    } catch {
      return '';
    }
  }

  function saveBuildProxyPort(port) {
    try {
      if (Number.isInteger(port) && port >= 1024 && port <= 65535) {
        window.localStorage?.setItem(BUILD_PROXY_STORAGE_KEY, String(port));
      } else {
        window.localStorage?.removeItem(BUILD_PROXY_STORAGE_KEY);
      }
    } catch {
      // Ignore storage failures in restricted webviews.
    }
  }

  // PLAN_009: exact text of vpn_config._INSECURE_TLS_WARNING (ASCII apostrophe; tests compare it).
  const INSECURE_TLS_WARNING = "TLS certificate verification is disabled (skip-cert-verify: true) for at least one node. Anyone on the network path to that node can impersonate it, capture the node's password/UUID, see every destination (domain/IP) you visit, read or modify all non-HTTPS traffic, and change your exit IP. Prefer a certificate that can be verified; certificate fingerprint pinning is safer than disabling verification.";
  const INSECURE_TLS_TEXT = '有节点关闭了证书校验（skip-cert-verify: true）。到该节点的网络链路上的任何中间人都可以冒充节点、截获节点密码/UUID、看到你访问的全部目标（域名/IP）、读取或篡改所有非 HTTPS 流量，并改变你的出口 IP。仅在服务商只提供自签证书、且你接受这些风险时使用；更安全的做法是请服务商提供可校验的证书，证书指纹钉扎也比关闭校验安全（本版本尚不支持钉扎）。';
  // Same translations as preinstall.js (not exported there).
  const WARNINGS = {
    'Uploaded routing rules were replaced by MATCH,PROXY.': '原路由规则将替换为固定的代理路由。',
    'Uploaded DNS settings were replaced by tunneled guest DNS.': '原 DNS 设置将替换为经代理访问的客机 DNS。',
    'Uploaded TUN settings were replaced by owned guest TUN settings.': '原 TUN 设置将替换为受控客机 TUN。',
    'Uploaded proxy groups were replaced by the owned PROXY selector.': '原代理组将替换为受控的 PROXY 选择器。',
    'Uploaded controller settings and credentials were not adopted.': '不会沿用原控制接口或其凭据。',
    'Uploaded general settings were replaced by owned guest policy.': '原通用设置将替换为固定保护策略。',
    'Domain endpoints were pinned to validated public IPv4 addresses.': '域名已显式解析并固定为经过校验的公网 IPv4。',
    'Submitted node names were replaced by generated private identifiers.': '节点名称将替换为中性私有编号。',
    'Chained proxy dependencies were preserved; only entry nodes are allowed through the guest fence, PROXY selects chained exits first, and UDP is rejected when a chained exit disables UDP.': '已保留链式代理跳转关系：网络围栏仅放行入口节点，PROXY 选择器仅列出出口节点且优先使用首个链式出口；若落地节点不支持 UDP，客机内 UDP 流量将被直接拒绝。',
    'Chained SOCKS5/HTTP exit nodes without TLS send credentials and target hosts unencrypted from the upstream proxy to the exit server.': '未启用 TLS 的 SOCKS5/HTTP 落地节点将在中转服务器到落地服务器之间明文传输节点凭据与访问目标（客机到中转仍走加密隧道）。',
    "TLS certificate verification is disabled (skip-cert-verify: true) for at least one node. Anyone on the network path to that node can impersonate it, capture the node's password/UUID, see every destination (domain/IP) you visit, read or modify all non-HTTPS traffic, and change your exit IP. Prefer a certificate that can be verified; certificate fingerprint pinning is safer than disabling verification.": INSECURE_TLS_TEXT,
  };

  const VPN_ISSUE_MESSAGES = {
    yaml_empty: 'YAML 内容为空或未读取到有效文档。',
    yaml_size_exceeded: 'YAML 文件大小超出 256 KiB 上限。',
    yaml_control_chars: 'YAML 包含不允许的控制字符，请重新导出纯文本配置。',
    yaml_tab_indentation: 'YAML 缩进不能使用 Tab 制表符，请改为空格缩进。',
    yaml_unterminated_quote: 'YAML 存在未闭合的引号字符串，请检查引号配对。',
    yaml_directive_disallowed: '不允许使用 YAML 指令（%），请移除文件头指令行。',
    yaml_multi_document: '仅支持单个 YAML 文档，请去掉多余的 --- / ... 文档分隔内容。',
    yaml_duplicate_key: '同一对象下存在重复的键名，请删除或合并重复项。',
    yaml_anchor_alias: '为保证安全，不支持 YAML 锚点（&）与别名（*），请展开节点配置。',
    yaml_tag_disallowed: '为保证安全，不支持自定义 YAML 标签（!）。',
    yaml_merge_key: '不支持 YAML 合并键（<<），请直接写出完整字段。',
    yaml_disallowed_class: 'YAML 包含不受支持的对象类型或未经允许的标量格式。',
    yaml_ambiguous_boolean: '检测到 yes/no/on/off 等易歧义布尔写法，请改用 true/false 或加上引号。',
    yaml_float_disallowed: '不支持浮点数取值，请检查端口或数值字段是否为整数。',
    yaml_date_disallowed: '检测到未加引号的日期时间标量，请改为带引号的字符串。',
    yaml_invalid_key: '映射键名必须是有效字符串且不超过 256 字节。',
    yaml_depth_limit: 'YAML 嵌套层级或节点数量超出安全限制。',
    yaml_syntax_error: 'YAML 语法解析失败，请检查缩进、冒号和引号配对。',
    yaml_path_invalid: 'YAML 文件路径格式无效（仅支持本机 .yaml / .yml 规范绝对路径）。',
    yaml_file_unsafe: '无法安全读取指定的 YAML 文件，请检查权限、链接及文件大小。',
    yaml_file_changed: '指定的 YAML 文件自检查后已发生变化，请重新检查确认后再保存。',
    too_many_nodes: '配置中节点数量超过 16 个上限，请在下方勾选最多 16 个节点后继续。',
    too_many_nodes_for_inspect: '配置文件节点总数超过单次体检上限（128 个），请裁剪配置文件后重试。',
    invalid_selection: '节点筛选索引无效、未按顺序排列或与当前模式不匹配。',
    invalid_node_type: 'proxies 列表中存在非对象类型的条目，请检查缩进。',
    unsupported_directive: '不支持 script / provider / path / file 等外部下载或脚本指令。',
    unsupported_proxy_type: '节点协议不受支持（仅支持 tuic、vless、trojan、ss、hysteria2、anytls 及链式 socks5/http）。',
    unsupported_proxy_options: '节点包含未审核的扩展字段（如 ws-opts / grpc-opts / plugin 等）。',
    chain_only_proxy_type: 'SOCKS5 / HTTP 仅能作为链式出口节点（需填写 dialer-proxy），不可用作上游节点。',
    invalid_server: '服务器地址为空或格式无效，请填写公网 IPv4 或域名。',
    private_ip_forbidden: '服务器地址不能是本机、内网、保留网段或 IPv6 地址，请使用公网 IPv4。',
    invalid_server_syntax: '服务器地址格式无效，请填写公网 IPv4 或合法域名（不包含端口或路径）。',
    domain_resolver_required: '节点使用了域名地址，请勾选下方“允许本机解析节点域名”。',
    domain_requires_dns_consent: '该节点使用域名地址，保存时需勾选下方本机 DNS 解析确认。',
    invalid_port: '端口号无效，请修改为 1–65535 之间的整数。',
    port_53_forbidden: '不允许使用 53 端口，请改用其他有效端口。',
    invalid_boolean: '布尔字段类型错误，请使用 true 或 false（不加引号）。',
    chain_only_udp_unsupported: '链式 SOCKS5 / HTTP 出口节点不支持开启 UDP，请改为 udp: false 或移除。',
    chain_only_option_invalid: 'SOCKS5 / HTTP 出口节点参数格式无效。',
    insecure_tls_without_tls: '未开启 TLS 时不能设置 skip-cert-verify: true。',
    missing_credentials: 'SOCKS5 / HTTP 节点认证需同时提供 username 和 password。',
    http_sni_requires_tls: 'HTTP 节点仅在启用 tls: true 时支持配置 sni。',
    socks5_tls_requires_ipv4: 'SOCKS5 启用 TLS 时，server 必须为公网 IPv4 字面量。',
    anytls_session_option_invalid: 'AnyTLS 会话保活参数超出允许整数范围。',
    vless_reality_insecure_tls: 'VLESS Reality 模式不支持设置 skip-cert-verify: true。',
    disable_sni_forbidden: '不允许启用 disable-sni: true。',
    invalid_sni: 'SNI / servername 必须是合法域名或公网 IPv4。',
    invalid_alpn: 'ALPN 必须为 1–8 项合法协议名列表。',
    invalid_fingerprint: 'client-fingerprint 不在支持列表（chrome/firefox/safari/ios/android/edge）。',
    unsupported_ss_cipher: 'Shadowsocks 仅支持 aes-128-gcm、aes-256-gcm 或 chacha20-ietf-poly1305。',
    invalid_password: '密码字段缺失或格式无效，请补充有效密码。',
    invalid_uuid: 'UUID 格式无效，请填写标准非零 UUID。',
    tuic_enum_invalid: 'TUIC 枚举参数无效（请检查 congestion-controller / udp-relay-mode）。',
    tuic_integer_invalid: 'TUIC 数值参数超出允许整数范围。',
    unsupported_network_transport: 'VLESS 与 Trojan 仅支持 TCP 传输（network: tcp）。',
    tls_required: 'VLESS 与 Trojan 必须启用 tls: true。',
    unsupported_vless_flow: '不支持的 VLESS flow 参数（仅支持空值或 xtls-rprx-vision）。',
    unsupported_packet_encoding: '不支持的 packet-encoding（仅支持 xudp）。',
    reality_opts_invalid: 'VLESS Reality 需要同时包含 public-key 与 short-id 的映射。',
    reality_public_key_invalid: 'VLESS Reality public-key 必须是 43 位非全零 URL-safe Base64。',
    reality_short_id_invalid: 'VLESS Reality short-id 必须是 0–16 位偶数十六进制字符串。',
    hysteria2_bandwidth_invalid: 'Hysteria2 up / down 速率必须是 1–100000 之间的整数。',
    hysteria2_obfs_invalid: 'Hysteria2 混淆仅支持 obfs: salamander 且必须提供 obfs-password。',
    invalid_node_name: '节点 name 必须为 1–256 字节的非空字符串。',
    dialer_proxy_invalid: 'dialer-proxy 必须为非空上游节点名称。',
    dialer_proxy_reserved: 'dialer-proxy 不能引用 direct / reject 等内置出站名称。',
    dialer_proxy_target_missing: 'dialer-proxy 引用的上游节点未在本次选中节点中找到，请检查拼写或勾选该上游节点。',
    dialer_proxy_target_duplicate: 'dialer-proxy 引用的上游节点名称存在重复，请改为唯一名称。',
    dialer_proxy_unselected: 'dialer-proxy 引用的上游节点未被当前选中，请一并勾选该上游节点。',
    chain_only_requires_dialer: 'SOCKS5 / HTTP 节点必须通过 dialer-proxy 指定加密上游，不能直接作为入口节点。',
    chain_only_cannot_be_upstream: 'SOCKS5 / HTTP 节点只能作为落地出口，不能充当其他节点的 dialer-proxy 上游。',
    dialer_proxy_loop: 'dialer-proxy 链路存在环路，请修正依赖关系。',
    dialer_proxy_depth_exceeded: 'dialer-proxy 链式跳转最多支持 4 跳。',
    udp_upstream_incompatible: '需要 UDP 转发的落地节点不能使用 AnyTLS 或 udp: false 的节点作为上游。',
    dns_resolution_failed: '节点域名解析失败或解析结果非公网单播 IPv4。',
    dns_failed: '域名 DNS 查询失败，未连接任何节点。',
    shared_root_and_chain_endpoint: '链式节点与入口节点不能共用完全相同的服务器地址与端口。',
    empty_entry_endpoints: '至少需要一个不依赖 dialer-proxy 的入口节点。',
    store_io_failed: '无法写入本机私有配置存储，请检查目录权限。',
    store_replay_failed: '私有配置策略复核未通过，请重新检查配置文件。',
  };

  const ALLOWED_ISSUE_KEYPATHS = new Set([
    'name', 'type', 'server', 'port', 'udp', 'dialer-proxy',
    'uuid', 'password', 'sni', 'disable-sni', 'reduce-rtt',
    'congestion-controller', 'udp-relay-mode', 'request-timeout',
    'heartbeat-interval', 'max-udp-relay-packet-size', 'alpn', 'skip-cert-verify',
    'tls', 'network', 'servername', 'flow', 'reality-opts', 'packet-encoding',
    'reality-opts.public-key', 'reality-opts.short-id', 'client-fingerprint',
    'cipher', 'up', 'down', 'obfs', 'obfs-password',
    'idle-session-check-interval', 'idle-session-timeout', 'min-idle-session',
    'username', 'root', 'proxies', 'proxies[i]', 'submission', 'yaml_text',
  ]);

  function formatVpnIssueText(iss) {
    const code = typeof iss?.code === 'string' ? iss.code : '';
    const msg = Object.hasOwn(VPN_ISSUE_MESSAGES, code)
      ? VPN_ISSUE_MESSAGES[code]
      : '未知校验项（请核对配置格式与节点字段）。';
    const prefix = [];
    if (Number.isInteger(iss?.node_index) && iss.node_index >= 1) {
      prefix.push(`节点 ${String(iss.node_index).padStart(2, '0')}`);
    }
    if (Number.isInteger(iss?.yaml_line) && iss.yaml_line >= 1) {
      prefix.push(`第 ${iss.yaml_line} 行`);
    }
    if (typeof iss?.keypath === 'string' && ALLOWED_ISSUE_KEYPATHS.has(iss.keypath)) {
      prefix.push(`字段 ${iss.keypath}`);
    }
    return prefix.length ? `[${prefix.join(' · ')}] ${msg}` : msg;
  }

  // ---------- small helpers ----------

  let cachedHostPlatform = '';

  function isWindowsHost() {
    if (cachedHostPlatform === 'windows') return true;
    if (lastData?.engine?.platform === 'windows') {
      cachedHostPlatform = 'windows';
      return true;
    }
    return false;
  }

  async function detectHostPlatform() {
    if (cachedHostPlatform || !currentToken()) return;
    try {
      const st = await req('/api/state', 'GET');
      if (st?.capabilities?.host_platform) {
        cachedHostPlatform = String(st.capabilities.host_platform);
        syncTartGroup();
      }
    } catch (_) {
      // Ignore; refresh() will keep retrying.
    }
  }

  function hostName() {
    return isWindowsHost() ? 'Windows 电脑' : 'Mac';
  }

  function syncPlatformCopy() {
    if (!isWindowsHost()) return;
    const noteTitle = document.querySelector('.sidebar-note strong');
    if (noteTitle) noteTitle.textContent = '你的 Windows，你的边界。';
    const headingSub = document.querySelector('.page-heading p');
    if (headingSub) headingSub.textContent = '每台都是独立的小电脑，彼此隔开，也和你的 Windows 电脑隔开。';
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function currentToken() {
    try {
      if (typeof window.__goldGetToken === 'function') {
        const mem = window.__goldGetToken();
        if (mem) return mem;
      }
    } catch (_) { /* ignore */ }
    try {
      return sessionStorage.getItem(TOKEN_KEY) || '';
    } catch (_) {
      return '';
    }
  }

  async function req(path, method = 'GET', body = undefined, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const token = currentToken();
    if (!token) throw new Error('还没连上本机服务');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
      const init = { method, headers, signal: controller.signal, cache: 'no-store', credentials: 'same-origin', redirect: 'error' };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      const resp = await fetch(path, init);
      let data = {};
      try {
        data = await resp.json();
      } catch (_) {
        data = {};
      }
      if (!resp.ok || data.ok !== true) {
        if (resp.status === 401 || resp.status === 403) {
          window.dispatchEvent(new CustomEvent('gold-auth-error', { detail: { status: resp.status } }));
          const authErr = new Error('访问被拒绝，请重新连接本机服务或重新配置访问令牌。');
          authErr.code = data.code || 'unauthorized';
          authErr.status = resp.status;
          throw authErr;
        }
        const fallback = typeof data.error === 'string' ? data.error : `请求失败（HTTP ${resp.status}）`;
        const hint = typeof data.code === 'string' && Object.hasOwn(ERROR_HINTS, data.code) ? ERROR_HINTS[data.code] : '';
        const err = new Error(hint || fallback);
        err.code = data.code;
        err.status = resp.status;
        err.details = data && typeof data.details === 'object' ? data.details : null;
        throw err;
      }
      return data;
    } catch (err) {
      if (err && err.name === 'AbortError') {
        const timeoutErr = new Error('请求等待超时。操作可能已被服务接收，请先刷新状态核对，不要盲目重复操作。');
        timeoutErr.code = 'timeout';
        throw timeoutErr;
      }
      if (err instanceof TypeError) {
        throw new Error('无法连接本机服务，请确认管理器仍在运行。');
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  function showNotice(msg, isError = false) {
    const region = document.getElementById('toast-region');
    if (!region) return;
    const item = el('div', `toast${isError ? ' error' : ''}`, msg);
    region.append(item);
    while (region.children.length > 4) region.firstElementChild.remove();
    setTimeout(() => item.remove(), isError ? 9000 : 5000);
  }

  // Every interactive node rendered here gets a stable key, so focus and open menus
  // survive a re-render (the old 3-second full rebuild dropped focus to <body>).
  function btn(label, cls, handler, { disabled = false, key = '', title = '' } = {}) {
    const b = el('button', cls, label);
    b.type = 'button';
    b.disabled = disabled;
    if (key) b.dataset.dk = key;
    if (title) b.title = title;
    b.addEventListener('click', handler);
    return b;
  }

  function findByKey(key) {
    if (!key) return null;
    return document.querySelector(`[data-dk="${CSS.escape(key)}"]`);
  }

  // '_' is doubled first so "a b" (a_20b) and "a_20b" (a__20b) can't share an ID.
  function slug(name) {
    return encodeURIComponent(String(name)).replace(/_/g, '__').replace(/%/g, '_');
  }

  // Keys are namespaced so a VM called "engine" or "nav" can't collide with fixed keys.
  function vk(name, part) {
    return `vm:${JSON.stringify(String(name))}:${part}`;
  }

  // Cards are no longer rebuilt on every poll, so a click handler must not trust the VM object it
  // was built with: dialogs (shares, proxy) need the newest copy, including fields the card doesn't show.
  function latestVM(vm) {
    const list = Array.isArray(lastData?.vms) ? lastData.vms : [];
    return list.find((v) => v.name === vm.name) || vm;
  }

  // Put focus back only if it was lost (sits on <body>); skip hidden or disabled targets.
  function restoreFocus(key, fallback = '') {
    const active = document.activeElement;
    if (active && active !== document.body) return;
    for (const k of [key, fallback]) {
      const n = findByKey(k);
      if (n && !n.disabled && n.getClientRects().length) {
        n.focus({ preventScroll: true });
        return;
      }
    }
  }

  function gib(mib) {
    const n = Number(mib);
    if (!Number.isFinite(n)) return '—';
    return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} GiB`;
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { /* fall back below */ }
    try {
      const ta = el('textarea', 'debian-offscreen');
      ta.value = text;
      ta.setAttribute('readonly', '');
      document.body.append(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (_) {
      return false;
    }
  }

  function engineFlags() {
    const eng = lastData?.engine || {};
    const missing = [];
    if (!eng.helper_ready) missing.push('虚拟机引擎');
    if (!eng.gvproxy_ready) missing.push('网络组件');
    if (!eng.mihomo_ready) missing.push('代理组件');
    const build = lastData?.golden_build || null;
    const goldenOp = lastData?.golden_operation || null;
    return {
      eng,
      build,
      goldenOp,
      building: Boolean(build && build.active),
      goldenBusy: Boolean((build && build.active) || goldenOp),
      goldenReady: Boolean(eng.golden_ready),
      missing,
    };
  }

  function startGoldenRecoveryPolling() {
    if (goldenRecoveryTimer !== null) return;
    let ticks = 0;
    const poll = async () => {
      goldenRecoveryTimer = null;
      ticks += 1;
      await refresh(true);
      if ((lastData?.golden_operation || lastData?.golden_build?.active) && ticks < 360) {
        goldenRecoveryTimer = setTimeout(poll, POLL_MS);
      }
    };
    goldenRecoveryTimer = setTimeout(poll, POLL_MS);
  }

  // ---------- dialogs ----------

  function buildDialogShell(title, description, danger = false) {
    const opener = document.activeElement;
    // Opened from a "⋯"/"高级" menu item: the item is hidden once the menu folds, so return to the toggle.
    const openerKey = returnFocusKey || opener?.dataset?.dk || '';
    returnFocusKey = '';
    const dialog = el('dialog', 'modal share-modal debian-modal');
    const form = el('form', '');
    form.noValidate = true;
    const head = el('div', 'modal-heading');
    head.append(el('h2', '', title));
    const closeBtn = el('button', 'icon-button', '×');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', '关闭对话框');
    head.append(closeBtn);
    form.append(head);
    if (description) form.append(el('p', danger ? 'write-warning' : 'modal-description', description));
    dialog.append(form);
    document.body.append(dialog);

    function close() {
      if (dialog.open) dialog.close();
      dialog.remove();
      const byKey = openerKey ? findByKey(openerKey) : null;
      const back = (byKey && byKey.getClientRects().length) ? byKey : ((opener && document.body.contains(opener)) ? opener : null);
      if (back && typeof back.focus === 'function') back.focus();
    }
    closeBtn.addEventListener('click', close);
    dialog.addEventListener('cancel', (ev) => {
      ev.preventDefault();
      close();
    });
    return { dialog, form, close };
  }

  function fieldNode(spec) {
    const wrap = el('div', 'field');
    const label = el('label', '', spec.label);
    const id = `debian-f-${spec.name}-${Math.random().toString(36).slice(2, 8)}`;
    label.htmlFor = id;
    let input;
    if (spec.type === 'select') {
      input = document.createElement('select');
      input.id = id;
      for (const optSpec of (spec.options || [])) {
        const opt = document.createElement('option');
        opt.value = String(optSpec.value);
        opt.textContent = String(optSpec.label);
        input.append(opt);
      }
      if (spec.value !== undefined && spec.value !== null) input.value = String(spec.value);
    } else {
      input = el('input', '');
      input.id = id;
      input.type = spec.type || 'text';
      input.autocomplete = 'off';
      input.spellcheck = false;
      if (spec.placeholder) input.placeholder = spec.placeholder;
      if (spec.value !== undefined && spec.value !== null) input.value = String(spec.value);
      if (spec.min !== undefined) input.min = String(spec.min);
      if (spec.max !== undefined) input.max = String(spec.max);
      if (spec.required !== false) input.required = true;
    }
    wrap.append(label, input);
    if (spec.hint) wrap.append(el('small', '', spec.hint));
    return { wrap, input };
  }

  function readValues(inputs) {
    const values = {};
    for (const [k, inp] of Object.entries(inputs)) {
      const raw = inp.value.trim();
      values[k] = inp.type === 'number' ? (raw === '' ? null : Number(raw)) : raw;
    }
    return values;
  }

  function openModal({ title, description, fields = [], advanced = [], submitLabel = '确认', danger = false, extra = null, onSubmit }) {
    const { dialog, form, close } = buildDialogShell(title, description, danger);
    const inputs = {};
    for (const spec of fields) {
      const { wrap, input } = fieldNode(spec);
      form.append(wrap);
      inputs[spec.name] = input;
    }
    if (advanced.length) {
      const more = el('details', 'debian-modal-advanced');
      more.append(el('summary', '', '高级设置'));
      for (const spec of advanced) {
        const { wrap, input } = fieldNode(spec);
        more.append(wrap);
        inputs[spec.name] = input;
      }
      form.append(more);
    }
    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');
    form.append(errorEl);

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    footer.append(cancelBtn);
    if (extra) {
      const extraBtn = el('button', 'button button-secondary', extra.label);
      extraBtn.type = 'button';
      extraBtn.addEventListener('click', () => {
        close();
        extra.onClick();
      });
      footer.append(extraBtn);
    }
    const submitBtn = el('button', `button ${danger ? 'button-danger' : 'button-primary'}`, submitLabel);
    submitBtn.type = 'submit';
    footer.append(submitBtn);
    form.append(footer);

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      submitBtn.disabled = true;
      try {
        await onSubmit(readValues(inputs));
        close();
      } catch (err) {
        errorEl.textContent = err.message || '操作失败';
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });
    dialog.showModal();
  }

  // ---------- engine (runtime environment) actions ----------

  function handlePrepareTools() {
    return withBusy(async () => {
      const body = {
        mode: 'ensure-tools',
        download_mihomo: true,
        download_gvproxy: true,
      };
      const savedPort = Number(savedBuildProxyPort());
      if (Number.isInteger(savedPort) && savedPort >= 1024 && savedPort <= 65535) {
        body.proxy_port = savedPort;
      }
      showNotice('正在准备并校验运行组件（首次下载在慢速网络下可能需要 5–10 分钟）…');
      try {
        await req('/api/debian/golden/prepare', 'POST', body, { timeoutMs: 900000 });
        showNotice('运行环境检查完成');
      } catch (err) {
        if (err && (err.code === 'timeout' || err.code === 'busy')) {
          await refresh(true);
          if (lastData?.golden_operation) {
            showNotice('后台正在准备运行组件，页面会自动同步最新状态，请稍候。');
            startGoldenRecoveryPolling();
            return;
          }
        }
        throw err;
      }
    });
  }

  function handleBuildGolden() {
    const rebuild = engineFlags().goldenReady;
    openModal({
      title: rebuild ? '重新准备运行环境' : '准备运行环境',
      description: rebuild
        ? '重新下载并安装一遍系统模板，通常几分钟，取决于网速。'
        : '第一次使用要下载并安装 Debian 系统、桌面、Chromium 浏览器和 Claude，通常几分钟，取决于网速。准备好以后，新建一台电脑只要几秒。',
      fields: [
        {
          name: 'mirror',
          label: 'Debian 软件源与系统镜像下载源',
          type: 'select',
          value: savedBuildMirror(),
          options: DEBIAN_MIRROR_OPTIONS,
          hint: '国内网络推荐选「中科大」或「南京大学」加速；仅影响 Debian 系统与软件包下载（所有文件均严格核验官方 GPG 签名或 SHA-256；所选镜像站——选清华/阿里云时系统镜像还包括中科大——会看到本次构建的下载请求，失败自动回退官方源；Claude 始终从官方源下载）。',
        },
        { name: 'proxy_port', label: '下载时用的本机代理端口（可选，国内或开了 Clash/Surge 时推荐填写）', type: 'number', value: savedBuildProxyPort(), min: 1024, max: 65535, required: false, placeholder: '例如 7897 或 7890', hint: `填写你 ${hostName()} 上代理软件的 HTTP/混合端口（不要填 SOCKS 端口）。只在准备时用，不影响电脑运行时的网络。` },
        {
          name: 'build_timeout_seconds',
          label: '准备与安装超时上限',
          type: 'select',
          value: '3600',
          options: [
            { value: '3600', label: '60 分钟 · 推荐/一般代理' },
            { value: '5400', label: '90 分钟 · 慢速网络/APT 重试' },
            { value: '1800', label: '30 分钟 · 高速直连' },
          ],
          hint: '国内网络或开启代理时建议保持 60 分钟或选 90 分钟；慢速硬件模拟环境建议 60 分钟以上。',
        },
      ],
      advanced: [
        { name: 'disk_gib', label: '系统模板磁盘容量（GiB）', type: 'number', value: 16, min: 12, max: 64, hint: '默认 16。实际只占用写进去的部分（通常 3–4 GiB）。' },
      ],
      submitLabel: '开始准备',
      onSubmit: async (v) => {
        const body = { disk_gib: v.disk_gib || 16 };
        const mirror = DEBIAN_MIRROR_KEYS.has(v.mirror) ? v.mirror : 'official';
        saveBuildMirror(mirror);
        if (mirror !== 'official') body.mirror = mirror;
        if (v.proxy_port !== null && !Number.isNaN(v.proxy_port)) {
          body.proxy_port = v.proxy_port;
          saveBuildProxyPort(v.proxy_port);
        } else {
          saveBuildProxyPort(null);
        }
        const tmo = Number(v.build_timeout_seconds);
        if (Number.isInteger(tmo) && tmo >= 300 && tmo <= 7200) {
          body.build_timeout_seconds = tmo;
        }
        try {
          await req('/api/debian/golden/build', 'POST', body, { timeoutMs: 60000 });
          showNotice('已开始准备运行环境，进度会显示在页面上');
          await refresh(true);
        } catch (err) {
          if (err && (err.code === 'timeout' || err.code === 'busy')) {
            await refresh(true);
            if (lastData?.golden_operation || lastData?.golden_build?.active) {
              showNotice('后台正在准备运行环境，页面会自动同步最新状态，请稍候。');
              startGoldenRecoveryPolling();
              return;
            }
          }
          throw err;
        }
      },
    });
  }

  function handleCancelGoldenBuild() {
    openModal({
      title: '取消准备运行环境？',
      description: '将中止当前的系统模板构建任务。已有的电脑和之前准备好的模板不受影响。',
      submitLabel: '取消构建',
      danger: true,
      onSubmit: async () => {
        await req('/api/debian/golden/cancel', 'POST', {}, { timeoutMs: 30000 });
        showNotice('已请求取消构建');
        await refresh(true);
      },
    });
  }

  async function handleClearDownloadCache() {
    let preview = null;
    try {
      preview = await req('/api/debian/cache', 'GET', undefined, { timeoutMs: 15000 });
    } catch (err) {
      showNotice(err?.message || '无法读取下载缓存状态', true);
      return;
    }
    const parts = Number(preview?.part_files_count || 0);
    const dirs = Number(preview?.stale_dirs_count || 0);
    const totalBytes = Number(preview?.total_reclaimable_bytes || 0);
    const totalMib = (totalBytes / (1024 * 1024)).toFixed(1);
    const summaryText = (parts === 0 && dirs === 0)
      ? '当前没有可清理的未完成下载分片或失效临时构建目录。已完成的母镜像与虚拟机数据不会被触碰。'
      : `将清理 ${parts} 个未完成下载分片和 ${dirs} 个失效临时构建目录，预计释放约 ${totalMib} MiB 磁盘空间。已完成的母镜像缓存与虚拟机数据不会被删除。`;
    openModal({
      title: '清理下载缓存',
      description: summaryText,
      submitLabel: '确认清理',
      danger: parts > 0 || dirs > 0,
      onSubmit: async () => {
        const res = await req('/api/debian/cache/clear', 'POST', { dry_run: false }, { timeoutMs: 30000 });
        const clearedMib = (Number(res?.cleared_bytes || 0) / (1024 * 1024)).toFixed(1);
        showNotice(`已清理下载缓存，释放约 ${clearedMib} MiB`);
        await refresh(true);
      },
    });
  }

  function handleImportGolden() {
    openModal({
      title: '导入已有的系统模板',
      description: '适合已经在别处准备好系统模板的人。导入时会复制一份，不改动原文件；导入失败时保留现在的模板。',
      fields: [
        { name: 'disk_path', label: '模板磁盘文件（disk.raw）的路径', placeholder: '/Users/你的用户名/…/disk.raw', hint: '在 Finder 里选中文件，按 ⌥⌘C 复制路径。' },
        { name: 'efi_path', label: '启动变量文件（efi-vars.bin）的路径', placeholder: '/Users/你的用户名/…/efi-vars.bin' },
      ],
      submitLabel: '导入',
      onSubmit: async (v) => {
        if (!v.disk_path || !v.efi_path) throw new Error('两个文件的路径都要填');
        try {
          await req('/api/debian/golden/prepare', 'POST', { mode: 'import', disk_path: v.disk_path, efi_path: v.efi_path }, { timeoutMs: 900000 });
          showNotice('系统模板已导入');
          await refresh(true);
        } catch (err) {
          if (err && (err.code === 'timeout' || err.code === 'busy')) {
            await refresh(true);
            if (lastData?.golden_operation) {
              showNotice('后台正在导入系统模板，页面会自动同步最新状态，请稍候。');
              startGoldenRecoveryPolling();
              return;
            }
          }
          throw err;
        }
      },
    });
  }

  // ---------- create ----------

  function suggestName() {
    const taken = new Set((lastData?.vms || []).map((v) => v.name));
    let n = 1;
    while (taken.has(`linux-${n}`)) n += 1;
    return `linux-${n}`;
  }

  function openMacOSFlow(errorEl) {
    const mac = document.getElementById('preinstall-new');
    if (!mac || mac.disabled) {
      const msg = '现在不能新建 macOS 虚拟机，可能还没连上本机服务，或者有任务正在进行。可以展开下方「macOS 虚拟机（兼容）」查看。';
      if (errorEl) {
        errorEl.textContent = msg;
        errorEl.hidden = false;
        return false;
      }
      showNotice(msg, true);
      return false;
    }
    const group = document.getElementById('tart-group');
    if (group) {
      group.hidden = false;
      group.open = true;
    }
    mac.click();
    return true;
  }

  function openCreateModal() {
    const f = engineFlags();
    // The Debian side may be unreadable; creating a macOS VM must still work then.
    const stateError = !lastData ? (pollError || '还没读到轻量电脑的状态') : '';
    const { dialog, form, close } = buildDialogShell('新建电脑', '');

    const typeBox = el('fieldset', 'debian-type-choice');
    typeBox.append(el('legend', '', '类型'));
    const optLinux = el('label', 'debian-type-option');
    const radioLinux = el('input', '');
    radioLinux.type = 'radio';
    radioLinux.name = 'debian-type';
    radioLinux.value = 'linux';
    radioLinux.checked = isWindowsHost() || !stateError;
    radioLinux.disabled = Boolean(stateError);
    let linuxNote = isWindowsHost()
      ? '基于 QEMU + WHPX 隔离运行，几秒克隆建好，独立代理防泄漏'
      : '几秒建好，比 macOS 虚拟机省内存和磁盘';
    if (stateError) linuxNote = `读取轻量电脑的状态失败，暂时不能新建：${stateError}`;
    else if (!f.goldenReady) linuxNote = f.building ? `运行环境还在准备（${f.build?.progress ?? 0}%），好了才能新建` : '第一次要先准备运行环境，通常几分钟';
    const linuxText = el('span', 'debian-type-text');
    linuxText.append(el('strong', '', 'Linux 轻量电脑'), el('span', 'debian-type-badge', '推荐'));
    optLinux.append(radioLinux, linuxText, el('small', '', linuxNote));
    const optMac = el('label', 'debian-type-option');
    const radioMac = el('input', '');
    radioMac.type = 'radio';
    radioMac.name = 'debian-type';
    radioMac.value = 'macos';
    radioMac.checked = !isWindowsHost() && Boolean(stateError);
    const macText = el('span', 'debian-type-text');
    macText.append(el('strong', '', 'macOS 虚拟机（兼容）'));
    optMac.append(radioMac, macText, el('small', '', '完整 macOS，要下载约 20 GB，新建要很久'));
    if (isWindowsHost()) {
      if (!stateError) typeBox.append(optLinux);
    } else {
      typeBox.append(optLinux, optMac);
    }
    form.append(typeBox);

    const linuxFields = el('div', 'debian-linux-fields');
    const name = fieldNode({ name: 'name', label: '名称', value: suggestName(), hint: '可以改。只能用字母、数字、中文、短横线或下划线。' });
    linuxFields.append(name.wrap);
    const more = el('details', 'debian-modal-advanced');
    more.append(el('summary', '', '高级设置（CPU 4 核 · 内存 4 GiB）'));
    const cpus = fieldNode({ name: 'cpus', label: 'CPU（核）', type: 'number', value: 4, min: 2, max: 16 });
    const mem = fieldNode({ name: 'memory_gib', label: '内存（GiB）', type: 'number', value: 4, min: 2, max: 64 });
    more.append(cpus.wrap, mem.wrap);
    linuxFields.append(more);
    form.append(linuxFields);

    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');
    form.append(errorEl);

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    const submitBtn = el('button', 'button button-primary', '新建');
    submitBtn.type = 'submit';
    footer.append(cancelBtn, submitBtn);
    form.append(footer);

    function sync() {
      const linux = isWindowsHost() ? true : radioLinux.checked;
      linuxFields.hidden = !linux || !f.goldenReady || Boolean(stateError);
      errorEl.hidden = !stateError || !isWindowsHost();
      if (isWindowsHost() && stateError) {
        errorEl.textContent = `读取轻量电脑状态失败：${stateError}`;
        submitBtn.textContent = '暂时不可用';
        submitBtn.disabled = true;
        return;
      }
      if (!linux) submitBtn.textContent = '继续';
      else if (f.goldenReady) submitBtn.textContent = '新建';
      else submitBtn.textContent = f.building ? '运行环境准备中…' : '先准备运行环境';
      submitBtn.disabled = linux && (Boolean(stateError) || (!f.goldenReady && f.building));
    }
    radioLinux.addEventListener('change', sync);
    radioMac.addEventListener('change', sync);
    sync();

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      if (radioMac.checked) {
        if (openMacOSFlow(errorEl)) close();
        return;
      }
      if (!f.goldenReady) {
        close();
        handleBuildGolden();
        return;
      }
      const v = readValues({ name: name.input, cpus: cpus.input, memory_gib: mem.input });
      if (!v.name) {
        errorEl.textContent = '请填写名称';
        errorEl.hidden = false;
        return;
      }
      submitBtn.disabled = true;
      try {
        await req('/api/debian/vms/create', 'POST', { name: v.name, cpus: v.cpus, memory_gib: v.memory_gib });
        showNotice(`已新建「${v.name}」。点「启动」开机。`);
        close();
        await refresh(true);
        revealCard(v.name);
      } catch (err) {
        errorEl.textContent = err.message || '新建失败';
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });
    dialog.showModal();
    if (f.goldenReady) name.input.select();
  }

  // ---------- per-VM actions ----------

  async function act(vm, action, extra = {}) {
    return req(`/api/debian/vms/${encodeURIComponent(vm.name)}/action`, 'POST', { action, ...extra });
  }

  // Runs one action at a time. Focus goes back where it was afterwards (the buttons are disabled,
  // then rebuilt, while the action runs); if that button is gone or disabled, to the card's "⋯".
  async function withBusy(fn, vm = null) {
    if (busy) {
      showNotice('上一个操作还没完成，请稍等', true);
      return;
    }
    const focusKey = returnFocusKey || document.activeElement?.dataset?.dk || '';
    returnFocusKey = '';
    busy = true;
    render(true);
    try {
      await fn();
    } catch (err) {
      showNotice(err.message || '操作失败', true);
    } finally {
      busy = false;
      await refresh(true);
      render(true);
      restoreFocus(focusKey, vm ? vk(vm.name, 'menu:toggle') : '');
    }
  }

  function startProtected(vm) {
    return withBusy(async () => {
      await act(vm, 'start', { network_mode: 'protected' });
      showNotice(`正在启动「${vm.name}」，经代理节点上网`);
    }, vm);
  }

  function startOffline(vm) {
    return withBusy(async () => {
      await act(vm, 'start', { network_mode: 'offline' });
      showNotice(`正在离线启动「${vm.name}」，这次不能上网`);
    }, vm);
  }

  function handleStartHeadless(vm) {
    const mode = vm.vpn_configured ? 'protected' : 'offline';
    openModal({
      title: `无桌面后台启动「${vm.name}」（不可交互）？`,
      description: '无桌面后台运行（不可交互）：不启动桌面、Chromium 与 Claude Desktop，也不开放 VNC 或 SSH 登录端口（无法交互输入命令）。仅会以 golduser 身份自动运行您此前在桌面模式下放到客机 /home/golduser/.config/gold-headless/autostart 的脚本；需要与宿主机交换文件请在脚本内读写已挂载的 /mnt/shared/<共享名>。',
      submitLabel: vm.vpn_configured ? '无桌面后台启动' : '离线无桌面启动',
      onSubmit: async () => {
        await withBusy(async () => {
          await act(vm, 'start', { network_mode: mode, headless: true });
          showNotice(
            mode === 'protected'
              ? `正在以无桌面后台模式启动「${vm.name}」（经代理节点上网 · 零入站端口）`
              : `正在以离线无桌面后台模式启动「${vm.name}」（无外网 · 零入站端口）`,
          );
        }, vm);
      },
    });
  }

  function handleStart(vm) {
    if (vm.vpn_configured) {
      startProtected(vm);
      return;
    }
    openModal({
      title: `离线启动「${vm.name}」？`,
      description: '这台电脑还没设置代理节点，启动后不能上网。需要上网的话，先设置代理节点。',
      submitLabel: '离线启动',
      extra: { label: '设置代理节点', onClick: () => openBindVPNModal(vm) },
      onSubmit: async () => {
        startOffline(vm);
      },
    });
  }

  const revealedPasswords = new Map();
  const revealTimers = new Map();
  const dismissedUpgradeResults = new Map();

  function hideRevealedPassword(name) {
    revealedPasswords.delete(name);
    const t = revealTimers.get(name);
    if (t) {
      clearTimeout(t);
      revealTimers.delete(name);
    }
  }

  function handleUpgradeClaude(vm) {
    if (vm.state === 'running') {
      openModal({
        title: `请先关闭「${vm.name}」再升级 Claude`,
        description: '原地升级 Claude Desktop 需要先正常关闭虚拟机（以保护磁盘并自动创建升级前备份）。请先点击卡片上的「关机」，待关机后再点「⋯ → 升级 Claude…」。如仅需升级命令行 Claude Code，可在客机终端直接执行 claude update。',
        submitLabel: '知道了',
        onSubmit: async () => {},
      });
      return;
    }
    if (!vm.vpn_configured) {
      openModal({
        title: `升级「${vm.name}」前需先设置代理节点`,
        description: '为了严格保持网络隔离，原地升级 Claude 全程仅通过该虚拟机绑定的独立代理节点下载，不会直连宿主机网络。请先绑定代理节点后再试。',
        submitLabel: '去设置代理节点',
        onSubmit: async () => {
          openBindVPNModal(latestVM(vm));
        },
      });
      return;
    }
    openModal({
      title: `原地升级「${vm.name}」的 Claude？`,
      description: '将以后台无桌面维护模式短暂启动这台虚拟机：仅通过已绑定的代理节点安全更新，不挂载宿主机共享文件夹，升级前自动创建磁盘备份（异常时自动回滚），完成后自动关机。个人文件与登录态会完整保留。',
      fields: [
        {
          name: 'target',
          label: '升级范围',
          type: 'select',
          value: 'all',
          options: [
            { value: 'all', label: '全部升级（推荐）— Claude Desktop 桌面版 + Claude Code 命令行' },
            { value: 'desktop', label: '仅升级 Claude Desktop 桌面版' },
            { value: 'cli', label: '仅升级 Claude Code 命令行' },
          ],
        },
      ],
      submitLabel: '开始原地升级',
      onSubmit: async (v) => {
        const target = ['all', 'desktop', 'cli'].includes(v.target) ? v.target : 'all';
        hideRevealedPassword(vm.name);
        await withBusy(async () => {
          const res = await act(vm, 'upgrade-claude', { target });
          showNotice(res?.message || `已开始原地升级「${vm.name}」的 Claude，完成后会自动关机`);
        }, vm);
      },
    });
  }

  function handleRecoverUpgrade(vm) {
    const mode = vm.upgrade_recovery_mode || 'rollback_or_recover';
    if (mode === 'manual_inspection_commit' || mode === 'manual_inspection') {
      const isCommitManual = mode === 'manual_inspection_commit';
      openModal({
        title: isCommitManual
          ? `「${vm.name}」需人工核查升级临时备份（新版已提交）`
          : `「${vm.name}」升级事务需人工核查（已锁定保护）`,
        description: isCommitManual
          ? '新版 Claude 升级已成功提交到磁盘，但临时备份的身份或磁盘链校验未通过。为防止误删或错误回滚，系统已保留现场且绝不会回滚新版磁盘。请先导出故障清单并人工核查备份文件或快照。'
          : '检测到升级事务记录损坏、或存在未记录可信 ID 的同名快照，无法安全自动清理或回滚。系统已保留当前磁盘与备份现场并锁定普通启动，请先导出故障清单并人工核查。',
        submitLabel: '导出故障清单',
        onSubmit: async () => {
          await handleExportUserData(latestVM(vm));
        },
      });
      return;
    }
    const isCommitClean = mode === 'cleanup_commit';
    const isRollbackClean = mode === 'cleanup_rollback';
    const title = isCommitClean
      ? `清理「${vm.name}」的升级临时备份？`
      : (isRollbackClean ? `清理「${vm.name}」的残留回滚备份？` : `恢复「${vm.name}」的升级前磁盘？`);
    const description = isCommitClean
      ? '新版 Claude 升级已成功提交，仅剩升级前创建的临时备份待清理。清理后不会回滚新版，即可恢复正常启动。'
      : (isRollbackClean
        ? '这台虚拟机的磁盘已恢复至升级前状态，仅剩残留临时快照待清理。清理后即可正常启动。'
        : '上次 Claude 原地升级未正常完成。将校验备份身份并安全恢复至升级前磁盘状态（若无法验证备份归属会保留现场，不会误删）。');
    const submitLabel = isCommitClean ? '清理升级临时备份' : (isRollbackClean ? '清理残留备份' : '恢复升级前磁盘');
    openModal({
      title,
      description,
      submitLabel,
      onSubmit: async () => {
        await withBusy(async () => {
          const res = await act(vm, 'recover-upgrade');
          showNotice(res?.message || '已完成 Claude 升级事务处理');
        }, vm);
      },
    });
  }

  function handleTogglePassword(vm) {
    if (revealedPasswords.has(vm.name)) {
      hideRevealedPassword(vm.name);
      render();
      return;
    }
    return withBusy(async () => {
      const res = await act(vm, 'reveal-vnc-password');
      if (res && typeof res.password === 'string' && res.password) {
        hideRevealedPassword(vm.name);
        revealedPasswords.set(vm.name, res.password);
        revealTimers.set(vm.name, setTimeout(() => {
          hideRevealedPassword(vm.name);
          render();
        }, 60000));
        render();
        if (typeof res.third_party_client_warning === 'string' && res.third_party_client_warning) {
          showNotice(res.third_party_client_warning);
        }
      }
    }, vm);
  }

  function handleCopyPassword(vm) {
    return withBusy(async () => {
      const res = await act(vm, 'copy-vnc-password');
      showNotice('登录密码已复制');
      if (typeof res?.third_party_client_warning === 'string' && res.third_party_client_warning) {
        showNotice(res.third_party_client_warning);
      }
    }, vm);
  }

  // Rich-clipboard snapshot warnings, per VM, until dismissed (never re-probed on poll).
  const richWarnings = new Map();

  function rememberRichWarning(name, warning) {
    if (!warning || typeof warning !== 'object' || warning.code !== 'rich_clipboard_detected') return;
    richWarnings.set(name, typeof warning.message === 'string' && warning.message
      ? warning.message
      : '当前瞬时快照提示：宿主机剪贴板里有富格式内容。双向模式下客机可能覆盖宿主机剪贴板，改用「仅宿主→客机」可防回写（若也不希望同步进客机请选「关闭」）。');
  }

  function handleOpenDesktop(vm) {
    return withBusy(async () => {
      const result = await act(vm, 'open-vnc', { check_rich_clipboard: true });
      showNotice(result.message);
      rememberRichWarning(vm.name, result.rich_clipboard_warning);
    }, vm);
  }

  function clipModeOf(vm) {
    if (typeof vm.clipboard_mode === 'string' && CLIPBOARD_MODES.includes(vm.clipboard_mode)) return vm.clipboard_mode;
    return vm.clipboard_enabled === false ? 'off' : 'bidirectional';
  }

  async function submitClipboardMode(vm, mode) {
    const res = await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/clipboard`, 'POST', { mode });
    if (mode !== 'bidirectional') richWarnings.delete(vm.name);
    rememberRichWarning(vm.name, res.rich_clipboard_warning);
    showNotice(res.message || `剪贴板模式已改为「${CLIPBOARD_MODE_LABELS[mode]}」`);
    return res;
  }

  function openClipboardModeModal(vm) {
    const current = clipModeOf(vm);
    const platformNote = isWindowsHost()
      ? '在 Windows 上收紧模式时，本 App 本次打开的旧桌面窗口会被自动关闭；重启本 App 前打开的窗口不受自动关闭保护，请手动关闭后重开。'
      : '收紧模式时已打开的旧桌面窗口会被自动关闭，重新「打开桌面」即按新模式连接。';
    openModal({
      title: `「${vm.name}」的剪贴板模式`,
      description: `「仅宿主→客机」：宿主机复制的文本会自动同步进这台电脑，但这台电脑里复制的内容不会回写或覆盖宿主机（不希望同步给客机时请选「关闭」）。「双向」：客机可以读写宿主机剪贴板。运行中的电脑客机侧需重启后生效。${platformNote}只有本 App 的「打开桌面」遵守这里的模式，第三方 VNC 客户端不受单向剪贴板保护。`,
      fields: [{
        name: 'mode',
        label: '剪贴板模式',
        type: 'select',
        value: current,
        options: CLIPBOARD_MODES.map((m) => ({ value: m, label: m === current ? `${CLIPBOARD_MODE_LABELS[m]}（当前）` : CLIPBOARD_MODE_LABELS[m] })),
      }],
      submitLabel: '保存',
      onSubmit: async (v) => {
        const mode = CLIPBOARD_MODES.includes(v.mode) ? v.mode : current;
        if (mode === current) return;
        await submitClipboardMode(vm, mode);
        await refresh(true);
      },
    });
  }

  function handleAdoptHostToGuest(vm) {
    return withBusy(async () => {
      await submitClipboardMode(vm, 'host_to_guest');
    }, vm);
  }

  function dismissRichWarning(vm) {
    richWarnings.delete(vm.name);
    render(true);
  }

  // ---------- G02: read-only preflight drawer ----------

  function preflightRow(status, label, message) {
    const st = Object.hasOwn(PREFLIGHT_STATUS_LABELS, status) ? status : 'warn';
    const li = el('li', `debian-preflight-item is-${st}`);
    li.append(
      el('span', `preflight-chip ${st}`, PREFLIGHT_STATUS_LABELS[st]),
      el('strong', 'debian-preflight-label', label),
      el('span', 'debian-preflight-message', message || ''),
    );
    return li;
  }

  function renderVmPreflight(box, res) {
    box.replaceChildren();
    const overall = Object.hasOwn(PREFLIGHT_STATUS_LABELS, res?.overall) ? res.overall : 'warn';
    const headline = {
      ok: '全部通过，可以放心启动。',
      warn: '有需要留意的项目，一般不影响启动。',
      fail: '有未通过的项目，直接启动很可能失败。',
    }[overall];
    box.append(el('p', `debian-preflight-summary is-${overall}`, headline));
    if (res?.busy) box.append(el('p', 'modal-description', '这台电脑正在执行其他操作，运行锁与端口检查已跳过。'));
    const list = el('ul', 'debian-preflight-list');
    for (const c of (Array.isArray(res?.checks) ? res.checks : [])) {
      const label = typeof c?.id === 'string' && Object.hasOwn(PREFLIGHT_LABELS, c.id) ? PREFLIGHT_LABELS[c.id] : '其他检查';
      list.append(preflightRow(c?.status, label, typeof c?.message === 'string' ? c.message : ''));
    }
    box.append(list);
    const shares = Array.isArray(res?.shares) ? res.shares : [];
    if (shares.length) {
      box.append(el('p', 'debian-preflight-subtitle', '共享文件夹'));
      const sl = el('ul', 'debian-preflight-list');
      for (const s of shares) {
        const code = typeof s?.status === 'string' && Object.hasOwn(SHARE_STATUS_LABELS, s.status) ? s.status : 'unreadable';
        const status = code === 'ok' ? 'ok' : (code === 'disabled' ? 'ok' : 'warn');
        sl.append(preflightRow(status, String(s?.name || '（未命名）'), SHARE_STATUS_LABELS[code]));
      }
      box.append(sl);
    }
    const stamp = [
      Number.isInteger(res?.build_number) ? `构建 ${res.build_number}` : '',
      typeof res?.checked_at === 'string' ? `检查于 ${res.checked_at.replace('T', ' ').slice(0, 19)}` : '',
    ].filter(Boolean).join(' · ');
    if (stamp) box.append(el('p', 'debian-menu-status muted', stamp));
  }

  function openPreflightDrawer(title, description, load, paint, extraButtons = []) {
    const { dialog, form, close } = buildDialogShell(title, description);
    dialog.className += ' debian-preflight-drawer';
    const box = el('div', 'debian-preflight');
    box.setAttribute('aria-live', 'polite');
    box.append(el('p', 'modal-description', '正在检查（只读，不会改动任何文件）…'));
    form.append(box);
    const footer = el('div', 'modal-footer');
    const closeBtn = el('button', 'button button-secondary', '关闭');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', close);
    const againBtn = el('button', 'button button-secondary', '重新检查');
    againBtn.type = 'button';
    footer.append(closeBtn, againBtn);
    const extras = extraButtons.map((spec) => {
      const b = el('button', `button ${spec.danger ? 'button-danger' : 'button-primary'}`, spec.label);
      b.type = 'button';
      b.hidden = true;
      b.addEventListener('click', () => {
        const res = b.preflightResult;
        close();
        spec.onClick(res);
      });
      footer.append(b);
      return { spec, b };
    });
    form.append(footer);
    form.addEventListener('submit', (ev) => ev.preventDefault());
    let seq = 0;
    const run = async () => {
      const mine = ++seq;
      againBtn.disabled = true;
      try {
        const res = await load();
        if (mine !== seq) return;
        paint(box, res);
        for (const { spec, b } of extras) {
          b.preflightResult = res;
          b.hidden = !spec.visible(res);
        }
      } catch (err) {
        if (mine !== seq) return;
        box.replaceChildren(el('p', 'form-error', err?.message || '检查失败'));
      } finally {
        if (mine === seq) againBtn.disabled = false;
      }
    };
    againBtn.addEventListener('click', run);
    dialog.showModal();
    run();
    return { dialog, close };
  }

  function handlePreflight(vm) {
    openPreflightDrawer(
      `「${vm.name}」运行前自检`,
      '只读检查磁盘、引擎、网络组件、共享文件夹和端口等项目，不会启动或修改这台电脑。',
      () => req(`/api/debian/vms/${encodeURIComponent(vm.name)}/preflight`, 'GET', undefined, { timeoutMs: 60000 }),
      renderVmPreflight,
    );
  }

  // ---------- G04: read-only fault manifest export ----------

  function handleExportUserData(vm) {
    openModal({
      title: `导出「${vm.name}」的故障清单`,
      description: '只读导出：只包含配置元数据、共享文件夹的名称与文件数量、脱敏后的串口日志尾部；不包含任何文件内容、密码或代理节点信息。文件保存到「下载 / GoldVM-Exports」，最多保留最近 20 份。',
      submitLabel: '导出',
      onSubmit: async () => {
        const res = await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/export-user-data`, 'POST', { reveal: true }, { timeoutMs: 60000 });
        showNotice(res.revealed
          ? (res.message || '故障清单已导出')
          : `${res.message || '故障清单已导出'}（文件在「下载」文件夹的 GoldVM-Exports 里）`);
      },
    });
  }

  // ---------- G04: upgrade preflight and golden template rollback ----------

  function upgradeLine(box, label, value, warn = false) {
    const p = el('p', `debian-card-line${warn ? ' is-warn' : ''}`);
    p.append(el('span', 'debian-line-label', label), el('span', '', value));
    box.append(p);
  }

  function rollbackBlockerText(reason) {
    return typeof reason === 'string' && Object.hasOwn(ROLLBACK_BLOCKERS, reason) ? ROLLBACK_BLOCKERS[reason] : '上一代模板不可用';
  }

  function renderUpgradePreflight(box, res) {
    box.replaceChildren();
    const gen = typeof res?.current_generation === 'string' ? res.current_generation : '';
    upgradeLine(box, '当前模板', gen ? `第 ${gen} 代` : (res?.legacy_layout ? '旧版目录布局（不支持回退）' : '尚未准备'));
    if (Number.isInteger(res?.build_number)) upgradeLine(box, '应用构建', String(res.build_number));
    if (res?.template_compatible === true) upgradeLine(box, '兼容性', '与本版本兼容');
    else if (res?.template_compatible === false) upgradeLine(box, '兼容性', '与本版本不兼容，建议重新准备运行环境', true);
    if (res?.can_rollback) {
      const t = res.rollback_target || {};
      const build = Number.isInteger(t.build_number) ? ` · 构建 ${t.build_number}` : '';
      upgradeLine(box, '可回退到', `${typeof t.generation === 'string' ? `第 ${t.generation} 代` : '上一代模板'}${build}`);
    } else {
      upgradeLine(box, '回退', `暂不可用：${rollbackBlockerText(res?.rollback_blocker)}`);
    }
    const d = res?.disk || {};
    if (d.ok === false) upgradeLine(box, '磁盘', d.error_code === 'insufficient_disk_space' ? '可用空间不足' : '检查未完成', true);
    else if (Number.isFinite(Number(d.available_bytes))) upgradeLine(box, '磁盘', `可用 ${gib(Number(d.available_bytes) / (1024 * 1024))}`, Boolean(d.warning));
    const running = Array.isArray(res?.running_vms) ? res.running_vms : [];
    if (running.length) upgradeLine(box, '运行中', `${running.length} 台：${running.slice(0, 8).join('、')}${running.length > 8 ? ' …' : ''}`);
    if (res?.golden_operation_busy) upgradeLine(box, '任务', '已有准备、构建或回退任务正在进行', true);
    const warnings = (Array.isArray(res?.warnings) ? res.warnings : []).filter((w) => typeof w === 'string' && Object.hasOwn(UPGRADE_WARNINGS, w));
    if (warnings.length) {
      const ul = el('ul', 'debian-preflight-list');
      for (const w of warnings) ul.append(preflightRow('warn', '提示', UPGRADE_WARNINGS[w]));
      box.append(ul);
    } else {
      box.append(el('p', 'debian-preflight-summary is-ok', '没有发现影响升级或重新准备的问题。'));
    }
  }

  function loadUpgradePreflight() {
    return req('/api/debian/upgrade/preflight', 'GET', undefined, { timeoutMs: 60000 });
  }

  function handleUpgradePreflight() {
    openPreflightDrawer(
      '升级前检查',
      '只读检查系统模板兼容性、可否回退、磁盘空间和运行中的电脑，不会改动任何文件。',
      loadUpgradePreflight,
      renderUpgradePreflight,
      [{
        label: '回退到上一代系统模板…',
        danger: true,
        visible: (res) => Boolean(res?.can_rollback) && !res?.golden_operation_busy && !res?.build_in_progress,
        onClick: (res) => confirmRollbackGolden(res),
      }],
    );
  }

  function confirmRollbackGolden(pre) {
    const t = pre?.rollback_target || {};
    const target = typeof t.generation === 'string' ? `第 ${t.generation} 代` : '上一代';
    const build = Number.isInteger(t.build_number) ? `（构建 ${t.build_number}）` : '';
    const running = Array.isArray(pre?.running_vms) ? pre.running_vms.length : 0;
    openModal({
      title: '回退到上一代系统模板？',
      description: `系统模板将切回${target}${build}。当前这一代会被隔离，之后不会再被回退选中。已经建好的电脑各有独立磁盘，不受影响${running ? `（正在运行的 ${running} 台也不会被打断）` : ''}；之后新建的电脑使用回退后的模板。`,
      submitLabel: '确认回退',
      danger: true,
      onSubmit: async () => {
        let res;
        try {
          res = await req('/api/debian/golden/rollback', 'POST', {}, { timeoutMs: 180000 });
        } catch (err) {
          if (err?.details && typeof err.details.reason === 'string') {
            throw new Error(`未执行回退：${rollbackBlockerText(err.details.reason)}。当前模板保持不变。`);
          }
          throw err;
        }
        showNotice(res.message || '已回退到上一代系统模板');
        await refresh(true);
      },
    });
  }

  async function handleRollbackGolden() {
    let pre = null;
    try {
      pre = await loadUpgradePreflight();
    } catch (err) {
      showNotice(err?.message || '无法读取升级前检查结果', true);
      return;
    }
    if (pre?.golden_operation_busy || pre?.build_in_progress) {
      showNotice('已有准备、构建或回退任务正在进行，请稍后再试。', true);
      return;
    }
    if (!pre?.can_rollback) {
      showNotice(`暂不能回退：${rollbackBlockerText(pre?.rollback_blocker)}`, true);
      return;
    }
    confirmRollbackGolden(pre);
  }

  function handleShutdown(vm) {
    return withBusy(async () => {
      await act(vm, 'shutdown');
      showNotice(`已请求「${vm.name}」关机。如果很久没反应，可以在「⋯」里强制停止。`);
    }, vm);
  }

  function isStartingReservation(vm) {
    return vm.state === 'starting' && (vm.can_force_stop === false || (Object.hasOwn(vm, 'launcher_pid') && !vm.launcher_pid));
  }

  function isStoppingProlonged(vm) {
    if (vm.state !== 'stopping') return false;
    const since = stoppingSince.get(vm.name);
    return typeof since === 'number' && (Date.now() - since) >= STOPPING_HINT_MS;
  }

  function handleForceStop(vm) {
    if (vm.maintenance_mode === 'upgrade-claude' && vm.can_force_stop === false) {
      showNotice('当前阶段（创建备份或回滚磁盘中）暂不可强制停止，请等待当前步骤完成。', true);
      return;
    }
    if (isStartingReservation(vm)) {
      showNotice('这台电脑刚发起启动，主控进程尚未就绪，请等待几秒后再尝试强制停止。', true);
      return;
    }
    const inUpgrade = vm.maintenance_mode === 'upgrade-claude';
    openModal({
      title: inUpgrade ? `中止「${vm.name}」的 Claude 升级？` : `强制停止「${vm.name}」？`,
      description: inUpgrade
        ? '强行中止正在进行的 Claude 升级会立即终止维护虚拟机，并在退出后尝试根据升级前备份自动回滚磁盘。'
        : '相当于直接拔电源，电脑里没保存的内容会丢。先试「关机」，很久没反应再用这个。',
      submitLabel: inUpgrade ? '中止并回滚' : '强制停止',
      danger: true,
      onSubmit: async () => {
        try {
          await act(vm, 'force-stop', { confirm_name: vm.name });
        } catch (err) {
          if (err && err.code === 'wrong_state' && vm.state === 'starting') {
            throw new Error('这台电脑刚发起启动，主控进程尚未就绪，请等待几秒后刷新重试。');
          }
          throw err;
        }
        showNotice(inUpgrade ? `正在中止「${vm.name}」的升级并准备回滚` : `正在强制停止「${vm.name}」`);
        await refresh(true);
      },
    });
  }

  function handleRecover(vm) {
    openModal({
      title: `强制停止「${vm.name}」的残留进程？`,
      description: '将强制终止这台电脑残留的虚拟机与网络进程并释放运行锁，电脑里未保存的内容可能会丢失。清理完成后即可恢复正常操作。',
      submitLabel: '强制停止残留进程',
      danger: true,
      onSubmit: async () => {
        await act(vm, 'recover', { confirm_name: vm.name });
        showNotice(`已强制停止「${vm.name}」的残留进程`);
        await refresh(true);
      },
    });
  }

  function handleDelete(vm) {
    openModal({
      title: `删除「${vm.name}」？`,
      description: `会永久删除这台电脑里的所有内容，不能恢复。共享进去的 ${hostName()} 文件夹不会被删除；若已绑定信箱扩展，扩展会自动解除其槽位并将进行中任务移至旁路目录保留，绝不删除宿主机上的任务结果或共享原文件。`,
      submitLabel: '永久删除',
      danger: true,
      onSubmit: async () => {
        const res = await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/delete`, 'POST', {
          confirm_name: vm.name,
          acknowledge_erase: true,
        });
        hideRevealedPassword(vm.name);
        let msg = `已删除「${vm.name}」`;
        if (res?.addon_warning_code === 'slot_still_occupied') {
          msg += '（信箱槽位仍有共享客机或进行中任务占用，暂未释放）';
        } else if (res?.addon_warning_code === 'alias_cleanup_deferred') {
          msg += '（信箱别名清理已延后）';
        }
        showNotice(msg);
        await refresh(true);
      },
    });
  }

  async function handleCopyError(vm) {
    const text = `电脑：${vm.name}\n状态：${vm.state}\n错误：${vm.last_error || '（没有错误信息）'}`;
    const ok = await copyText(text);
    showNotice(ok ? '错误信息已复制' : '没能复制，请手动选中卡片上的错误文字复制', !ok);
  }

  function openBindVPNModal(vm) {
    const { dialog, form, close } = buildDialogShell(
      `为「${vm.name}」设置代理节点`,
      '可选择本地 Clash 配置文件、直接粘贴 YAML 内容，或手动填写节点参数。经代理启动时，虚拟机会自动通过代理同步系统时区；节点断开时虚拟机自动断网。',
    );

    const makeSelect = (name, labelText, options, hint = '') => {
      const wrap = el('div', 'field');
      const label = el('label', '', labelText);
      const select = el('select', '');
      const id = `debian-vpn-${name}-${Math.random().toString(36).slice(2, 8)}`;
      select.id = id;
      label.htmlFor = id;
      for (const [value, text] of options) {
        const opt = el('option', '', text);
        opt.value = value;
        select.append(opt);
      }
      wrap.append(label, select);
      if (hint) wrap.append(el('small', '', hint));
      return { wrap, select };
    };

    let activeMode = 'yaml_path';
    const tabBar = el('div', 'debian-vpn-tabs');
    tabBar.setAttribute('role', 'tablist');
    const tabSpecs = [
      ['yaml_path', '选择 YAML 文件'],
      ['yaml', '手动粘贴 YAML'],
      ['fields', '手动填写节点'],
    ];
    const tabButtons = {};

    // Panel 1: local YAML file path
    const panelFile = el('div', 'debian-vpn-panel');
    const path = fieldNode({
      name: 'path',
      label: '配置文件路径',
      required: false,
      placeholder: isWindowsHost() ? 'C:\\Users\\你的用户名\\Downloads\\clash.yaml' : '/Users/你的用户名/Downloads/clash.yaml',
      hint: isWindowsHost()
        ? '可点下方“选择 YAML 文件…”，或在资源管理器按 Shift+右键复制路径。文件只在本机检查，不会上传。'
        : '可点下方“选择 YAML 文件…”，或在 Finder 选中后按 ⌥⌘C 复制路径。文件只在本机检查，不会上传。',
    });
    const pathInput = path.input;
    const pickYamlBtn = btn('选择 YAML 文件…', 'button button-secondary', async () => {
      pickYamlBtn.disabled = true;
      errorEl.hidden = true;
      try {
        const picked = await req('/api/debian/pick-file', 'POST', { kind: 'yaml' });
        if (!picked.cancelled && picked.path) {
          pathInput.value = picked.path;
          pathInput.dispatchEvent(new Event('input'));
          pathInput.dispatchEvent(new Event('change'));
        }
      } catch (err) {
        errorEl.textContent = err.message;
        errorEl.hidden = false;
      } finally {
        pickYamlBtn.disabled = false;
      }
    });
    path.wrap.append(pickYamlBtn);
    panelFile.append(path.wrap);

    // Panel 2: manual paste / type YAML text
    const panelYaml = el('div', 'debian-vpn-panel');
    panelYaml.hidden = true;
    const yamlWrap = el('div', 'field');
    const yamlLabel = el('label', '', 'Clash YAML 内容');
    const yamlTextarea = el('textarea', 'debian-vpn-textarea');
    const yamlId = `debian-vpn-yaml-${Math.random().toString(36).slice(2, 8)}`;
    yamlTextarea.id = yamlId;
    yamlLabel.htmlFor = yamlId;
    yamlTextarea.rows = 8;
    yamlTextarea.spellcheck = false;
    yamlTextarea.autocomplete = 'off';
    yamlTextarea.placeholder = 'proxies:\n  - name: node-1\n    type: vless\n    server: 1.2.3.4\n    port: 443\n    uuid: 00000000-0000-0000-0000-000000000001\n    tls: true\n    servername: example.com';
    yamlWrap.append(
      yamlLabel,
      yamlTextarea,
      el('small', '', '直接粘贴含 proxies 列表的 Clash YAML（支持 vless / trojan / anytls / ss / tuic / hysteria2，以及通过 dialer-proxy 串联的链式代理和 socks5 / http 落地节点）。内容只在本机校验并加密保存，不会上传。'),
    );
    panelYaml.append(yamlWrap);

    // Panel 3: manual structured node fields
    const panelFields = el('div', 'debian-vpn-panel');
    panelFields.hidden = true;
    const protoSel = makeSelect('protocol', '节点协议', [
      ['vless', 'VLESS'],
      ['trojan', 'Trojan'],
      ['ss', 'Shadowsocks (ss)'],
      ['tuic', 'TUIC'],
      ['hysteria2', 'Hysteria2'],
      ['anytls', 'AnyTLS'],
    ]);
    const rowEndpoint = el('div', 'debian-vpn-grid');
    const serverField = fieldNode({ name: 'vpn-server', label: '服务器地址（公网 IPv4 或域名）', required: false, placeholder: '例如 1.2.3.4' });
    const portField = fieldNode({ name: 'vpn-port', label: '端口', type: 'number', required: false, min: 1, max: 65535, placeholder: '例如 443' });
    rowEndpoint.append(serverField.wrap, portField.wrap);

    const uuidField = fieldNode({ name: 'vpn-uuid', label: 'UUID', required: false, placeholder: '例如 11111111-2222-3333-4444-555555555555' });
    const passField = fieldNode({ name: 'vpn-password', label: '密码', type: 'password', required: false, placeholder: '节点密码' });
    const cipherSel = makeSelect('cipher', '加密方式', [
      ['aes-256-gcm', 'aes-256-gcm'],
      ['aes-128-gcm', 'aes-128-gcm'],
      ['chacha20-ietf-poly1305', 'chacha20-ietf-poly1305'],
    ]);
    const sniField = fieldNode({ name: 'vpn-sni', label: 'SNI / Server Name（可选）', required: false, placeholder: '例如 www.example.com' });

    const rowVless = el('div', 'debian-vpn-grid');
    const vlessSecSel = makeSelect('vless-sec', '传输安全', [
      ['tls', 'TLS'],
      ['reality', 'Reality'],
    ]);
    const vlessFlowSel = makeSelect('vless-flow', 'Flow（可选）', [
      ['', '无'],
      ['xtls-rprx-vision', 'xtls-rprx-vision'],
    ]);
    rowVless.append(vlessSecSel.wrap, vlessFlowSel.wrap);

    const rowReality = el('div', 'debian-vpn-grid');
    const realityKeyField = fieldNode({ name: 'vpn-reality-key', label: 'Reality 公钥 (public-key)', required: false, placeholder: '43 位 URL-safe Base64' });
    const realityShortField = fieldNode({ name: 'vpn-reality-sid', label: 'Reality Short ID（可选）', required: false, placeholder: '偶数位十六进制，如 a1b2' });
    rowReality.append(realityKeyField.wrap, realityShortField.wrap);

    const fpSel = makeSelect('fp', 'TLS 指纹（可选）', [
      ['', '默认'],
      ['chrome', 'chrome'],
      ['firefox', 'firefox'],
      ['safari', 'safari'],
      ['edge', 'edge'],
      ['ios', 'ios'],
      ['android', 'android'],
    ]);

    const rowTuic = el('div', 'debian-vpn-grid');
    const tuicCcSel = makeSelect('tuic-cc', '拥塞控制（可选）', [
      ['', '默认'],
      ['bbr', 'bbr'],
      ['cubic', 'cubic'],
      ['new_reno', 'new_reno'],
    ]);
    const tuicRelaySel = makeSelect('tuic-relay', 'UDP 中继模式（可选）', [
      ['', '默认'],
      ['native', 'native'],
      ['quic', 'quic'],
    ]);
    rowTuic.append(tuicCcSel.wrap, tuicRelaySel.wrap);

    const rowHy2 = el('div', 'debian-vpn-grid');
    const hy2ObfsSel = makeSelect('hy2-obfs', '混淆（可选）', [
      ['', '无'],
      ['salamander', 'salamander'],
    ]);
    const hy2ObfsPassField = fieldNode({ name: 'vpn-obfs-pass', label: '混淆密码', type: 'password', required: false, placeholder: 'salamander 密码' });
    rowHy2.append(hy2ObfsSel.wrap, hy2ObfsPassField.wrap);

    const udpLabel = el('label', 'checkbox-label');
    const udpInput = el('input', '');
    udpInput.type = 'checkbox';
    udpInput.checked = true;
    udpLabel.append(udpInput, el('span', '', '启用 UDP 转发'));

    panelFields.append(
      protoSel.wrap,
      rowEndpoint,
      uuidField.wrap,
      passField.wrap,
      cipherSel.wrap,
      sniField.wrap,
      rowVless,
      rowReality,
      fpSel.wrap,
      rowTuic,
      rowHy2,
      udpLabel,
    );

    function syncProtocolFields() {
      const kind = protoSel.select.value;
      const isVless = kind === 'vless';
      const isTrojan = kind === 'trojan';
      const isSs = kind === 'ss';
      const isTuic = kind === 'tuic';
      const isHy2 = kind === 'hysteria2';
      const isAnytls = kind === 'anytls';
      uuidField.wrap.hidden = !(isVless || isTuic);
      passField.wrap.hidden = isVless;
      cipherSel.wrap.hidden = !isSs;
      sniField.wrap.hidden = isSs;
      rowVless.hidden = !isVless;
      rowReality.hidden = !(isVless && vlessSecSel.select.value === 'reality');
      fpSel.wrap.hidden = !(isVless || isTrojan || isAnytls);
      rowTuic.hidden = !isTuic;
      rowHy2.hidden = !isHy2;
      hy2ObfsPassField.wrap.hidden = !(isHy2 && hy2ObfsSel.select.value === 'salamander');
    }

    const resolveLabel = el('label', 'checkbox-label');
    const resolveInput = el('input', '');
    resolveInput.type = 'checkbox';
    resolveLabel.append(resolveInput, el('span', '', '配置里的节点地址是域名（含链式代理的入口与落地节点）时勾选：在本机解析一次并固定成公网 IP'));

    const warnBox = el('div', 'write-warning');
    warnBox.hidden = true;
    // PLAN_009: pinned first, with its own default-unchecked box.
    const insecureBox = el('div', '');
    insecureBox.hidden = true;
    insecureBox.setAttribute('role', 'alert');
    const insecureLabel = el('label', 'checkbox-label');
    const insecureInput = el('input', '');
    insecureInput.type = 'checkbox';
    insecureLabel.append(insecureInput, el('span', '', '我已阅读上述风险，确认这些节点不校验证书'));
    insecureBox.append(el('strong', '', '风险：此配置关闭了 TLS 证书校验'), el('p', '', INSECURE_TLS_TEXT), insecureLabel);
    const warnList = el('ul', '');
    const normLabel = el('label', 'checkbox-label');
    const normInput = el('input', '');
    normInput.type = 'checkbox';
    normLabel.append(normInput, el('span', '', '我知道这些设置会被替换，继续保存'));
    const warnHeading = el('strong', '', '为了保证只走代理，下面这些设置会被替换：');
    warnBox.append(insecureBox, warnHeading, warnList, normLabel);

    const diagBox = el('div', 'debian-vpn-diagnostics');
    diagBox.hidden = true;
    diagBox.setAttribute('role', 'alert');

    const subsetBox = el('div', 'debian-vpn-subset');
    subsetBox.hidden = true;

    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');

    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    const inspectBtn = el('button', 'button button-secondary', '体检配置');
    inspectBtn.type = 'button';
    const submitBtn = el('button', 'button button-primary', '检查并保存');
    submitBtn.type = 'submit';
    footer.append(cancelBtn, inspectBtn, submitBtn);

    let pendingTicket = null;
    let pendingNormalization = false;
    let pendingInsecureTls = false;
    let selectedIndices = null;
    let inspectToken = null;

    function resetSelectionState() {
      selectedIndices = null;
      inspectToken = null;
      subsetBox.hidden = true;
      subsetBox.replaceChildren();
    }

    function resetDiagnosticBox() {
      diagBox.hidden = true;
      diagBox.replaceChildren();
    }

    function resetTicket(keepSubset = false) {
      const keep = keepSubset === true;
      pendingTicket = null;
      pendingNormalization = false;
      pendingInsecureTls = false;
      inspectToken = null;
      warnBox.hidden = true;
      insecureBox.hidden = true;
      insecureInput.checked = false;
      normInput.checked = false;
      submitBtn.textContent = '检查并保存';
      if (!keep) {
        resetSelectionState();
        resetDiagnosticBox();
      }
    }

    function renderSubsetSelector(details) {
      const nodes = Array.isArray(details?.nodes) ? details.nodes : [];
      if (!details?.requires_subset_selection || !nodes.length) {
        subsetBox.hidden = true;
        subsetBox.replaceChildren();
        return;
      }
      const maxSel = Number.isInteger(details.max_selectable_nodes) ? details.max_selectable_nodes : 16;
      const curSet = new Set(
        Array.isArray(selectedIndices) && selectedIndices.length
          ? selectedIndices
          : nodes.filter((nd) => {
            const errs = Array.isArray(nd.error_codes) ? nd.error_codes : (Array.isArray(nd.issue_codes) ? nd.issue_codes : []);
            return nd.selectable && errs.length === 0;
          }).slice(0, maxSel).map((nd) => nd.index),
      );
      if (curSet.size === 0) {
        for (const nd of nodes.slice(0, maxSel)) curSet.add(nd.index);
      }
      selectedIndices = [...curSet].sort((a, b) => a - b);

      subsetBox.replaceChildren();
      const countLine = el('strong', '', `配置共 ${details.total_nodes} 个节点（最多勾选 ${maxSel} 个导入）：`);
      const countHint = el('small', '', `已选 ${selectedIndices.length} / ${maxSel}`);
      subsetBox.append(countLine, countHint);
      const list = el('div', 'debian-vpn-subset-list');
      for (const nd of nodes) {
        const row = el('label', 'checkbox-label debian-vpn-subset-row');
        const cb = el('input', '');
        cb.type = 'checkbox';
        cb.checked = curSet.has(nd.index);
        cb.addEventListener('change', () => {
          if (cb.checked) {
            if (curSet.size >= maxSel) {
              cb.checked = false;
              errorEl.textContent = `最多只能选择 ${maxSel} 个节点`;
              errorEl.hidden = false;
              return;
            }
            curSet.add(nd.index);
          } else {
            curSet.delete(nd.index);
          }
          selectedIndices = curSet.size ? [...curSet].sort((a, b) => a - b) : null;
          countHint.textContent = `已选 ${curSet.size} / ${maxSel}`;
          errorEl.hidden = true;
          resetTicket(true);
        });
        const protoLabel = nd.protocol ? nd.protocol.toUpperCase() : '未知协议';
        const tags = [];
        if (nd.yaml_line) tags.push(`第 ${nd.yaml_line} 行`);
        if (nd.chain_exit_only) tags.push('仅作链式出口（不可作上游）');
        const errList = Array.isArray(nd.error_codes) ? nd.error_codes : (Array.isArray(nd.issue_codes) ? nd.issue_codes : []);
        if (errList.length) {
          tags.push(`异常(${errList.length})`);
        }
        const suffix = tags.length ? ` · ${tags.join(' · ')}` : '';
        row.append(cb, el('span', '', `${nd.display_label} · ${protoLabel}${suffix}`));
        list.append(row);
      }
      subsetBox.append(list);
      subsetBox.hidden = false;
    }

    function renderVpnDiagnostics(details) {
      diagBox.replaceChildren();
      if (!details || typeof details !== 'object') {
        diagBox.hidden = true;
        return;
      }
      const issues = Array.isArray(details.issues) ? details.issues.slice(0, 32) : [];
      const errCount = issues.filter((i) => i.severity === 'error').length;
      if (issues.length) {
        const titleTxt = errCount > 0
          ? `共发现 ${errCount} 项配置问题${details.issues_truncated ? '（仅展示前 32 项）' : ''}：`
          : '配置静态体检通过（含提示项）：';
        diagBox.append(el('strong', '', titleTxt));
        const ul = el('ul', '');
        for (const iss of issues) {
          ul.append(el('li', '', formatVpnIssueText(iss)));
        }
        diagBox.append(ul);
        diagBox.hidden = false;
      } else if (details.valid || details.ok) {
        diagBox.append(el('strong', '', `配置静态体检通过：共 ${details.total_nodes || 0} 个有效节点。`));
        diagBox.hidden = false;
      } else {
        diagBox.hidden = true;
      }
      renderSubsetSelector(details);
    }

    function setMode(mode) {
      activeMode = mode;
      panelFile.hidden = mode !== 'yaml_path';
      panelYaml.hidden = mode !== 'yaml';
      panelFields.hidden = mode !== 'fields';
      for (const [m, b] of Object.entries(tabButtons)) {
        const active = m === mode;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-selected', active ? 'true' : 'false');
      }
      errorEl.hidden = true;
      inspectBtn.hidden = mode === 'fields';
      resetTicket();
      if (mode === 'yaml_path') pathInput.focus();
      else if (mode === 'yaml') yamlTextarea.focus();
      else serverField.input.focus();
    }

    for (const [m, labelText] of tabSpecs) {
      const tabBtn = el('button', `debian-vpn-tab${m === activeMode ? ' is-active' : ''}`, labelText);
      tabBtn.type = 'button';
      tabBtn.setAttribute('role', 'tab');
      tabBtn.setAttribute('aria-selected', m === activeMode ? 'true' : 'false');
      tabBtn.addEventListener('click', () => setMode(m));
      tabButtons[m] = tabBtn;
      tabBar.append(tabBtn);
    }

    form.append(tabBar, panelFile, panelYaml, panelFields, resolveLabel, diagBox, subsetBox, warnBox, errorEl, footer);

    for (const inp of [
      pathInput, yamlTextarea, serverField.input, portField.input, uuidField.input,
      passField.input, sniField.input, realityKeyField.input, realityShortField.input, hy2ObfsPassField.input,
    ]) {
      inp.addEventListener('input', () => resetTicket(false));
    }
    for (const ctl of [
      resolveInput, udpInput, protoSel.select, cipherSel.select, vlessSecSel.select,
      vlessFlowSel.select, fpSel.select, tuicCcSel.select, tuicRelaySel.select, hy2ObfsSel.select,
    ]) {
      ctl.addEventListener('change', () => {
        syncProtocolFields();
        resetTicket();
      });
    }
    syncProtocolFields();

    function buildSubmission() {
      if (activeMode === 'yaml_path') {
        const p = pathInput.value.trim();
        if (!p) throw new Error('请填写配置文件路径');
        return { input_mode: 'yaml_path', path: p };
      }
      if (activeMode === 'yaml') {
        const txt = yamlTextarea.value;
        if (!txt.trim()) throw new Error('请粘贴或输入 Clash YAML 内容');
        return { input_mode: 'yaml', yaml_text: txt };
      }
      const kind = protoSel.select.value;
      const server = serverField.input.value.trim();
      const portRaw = portField.input.value.trim();
      const port = Number(portRaw);
      if (!server) throw new Error('请填写服务器地址');
      if (!/^\d+$/.test(portRaw) || !Number.isInteger(port) || port < 1 || port > 65535 || port === 53) {
        throw new Error('请填写有效端口（1–65535，不能为 53）');
      }
      const node = { type: kind, server, port, udp: Boolean(udpInput.checked) };
      if (kind === 'vless' || kind === 'tuic') {
        const u = uuidField.input.value.trim();
        if (!u) throw new Error('请填写 UUID');
        node.uuid = u;
      }
      if (kind !== 'vless') {
        const pw = passField.input.value;
        if (!pw) throw new Error('请填写节点密码');
        node.password = pw;
      }
      if (kind === 'ss') {
        node.cipher = cipherSel.select.value;
      } else {
        node['skip-cert-verify'] = false;
        const sni = sniField.input.value.trim();
        if (sni) node[kind === 'vless' ? 'servername' : 'sni'] = sni;
      }
      if (kind === 'vless' || kind === 'trojan') {
        node.tls = true;
        node.network = 'tcp';
      }
      if (kind === 'vless' || kind === 'trojan' || kind === 'anytls') {
        if (fpSel.select.value) node['client-fingerprint'] = fpSel.select.value;
      }
      if (kind === 'vless') {
        if (vlessFlowSel.select.value) node.flow = vlessFlowSel.select.value;
        if (vlessSecSel.select.value === 'reality') {
          const pubKey = realityKeyField.input.value.trim();
          const shortId = realityShortField.input.value.trim();
          if (!pubKey) throw new Error('Reality 模式需要填写 public-key');
          node['reality-opts'] = { 'public-key': pubKey, 'short-id': shortId };
        }
      }
      if (kind === 'tuic') {
        node['disable-sni'] = false;
        if (tuicCcSel.select.value) node['congestion-controller'] = tuicCcSel.select.value;
        if (tuicRelaySel.select.value) node['udp-relay-mode'] = tuicRelaySel.select.value;
      }
      if (kind === 'hysteria2' && hy2ObfsSel.select.value === 'salamander') {
        const opw = hy2ObfsPassField.input.value;
        if (!opw) throw new Error('salamander 混淆需要填写混淆密码');
        node.obfs = 'salamander';
        node['obfs-password'] = opw;
      }
      return { input_mode: 'fields', nodes: [node] };
    }

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      let submission;
      try {
        submission = buildSubmission();
      } catch (err) {
        errorEl.textContent = err.message;
        errorEl.hidden = false;
        return;
      }
      submitBtn.disabled = true;
      try {
        if (!pendingTicket) {
          if (activeMode === 'yaml_path' && Array.isArray(selectedIndices) && selectedIndices.length && !inspectToken) {
            const preInsp = await req('/api/preinstall/vpn/inspect', 'POST', {
              submission,
              selected_indices: selectedIndices,
            });
            if (typeof preInsp.inspect_token === 'string') inspectToken = preInsp.inspect_token;
            renderVpnDiagnostics(preInsp);
            if (!preInsp.valid) {
              errorEl.textContent = '所选节点存在静态配置问题，请按上方提示修正或调整选择。';
              errorEl.hidden = false;
              submitBtn.disabled = false;
              return;
            }
          }
          const valBody = {
            submission,
            allow_resolve: Boolean(resolveInput.checked),
          };
          if (Array.isArray(selectedIndices) && selectedIndices.length) {
            valBody.selected_indices = selectedIndices;
            if (inspectToken) valBody.inspect_token = inspectToken;
          }
          const validated = await req('/api/preinstall/vpn/validate', 'POST', valBody);
          const warnings = validated.summary?.warnings || [];
          pendingTicket = validated.configuration_id;
          pendingNormalization = Boolean(validated.summary?.normalization_required);
          pendingInsecureTls = Array.isArray(warnings) && warnings.includes(INSECURE_TLS_WARNING);
          if (pendingInsecureTls) pendingNormalization = true;
          if (pendingNormalization && warnings.length) {
            warnList.replaceChildren();
            for (const w of warnings.slice(0, 32)) {
              if (w === INSECURE_TLS_WARNING) continue; // Shown pinned above with its own checkbox.
              const translated = typeof w === 'string' && Object.hasOwn(WARNINGS, w) ? WARNINGS[w] : '另有固定策略变更，请重新核对配置文件。';
              warnList.append(el('li', '', translated));
            }
            insecureBox.hidden = !pendingInsecureTls;
            insecureInput.checked = false;
            // With nothing else replaced, the dedicated box is the only consent shown.
            const otherChanges = warnList.childElementCount > 0;
            warnHeading.hidden = !otherChanges;
            warnList.hidden = !otherChanges;
            normLabel.hidden = !otherChanges;
            warnBox.hidden = false;
            submitBtn.textContent = '确认并保存';
            submitBtn.disabled = false;
            return;
          }
        } else if (pendingInsecureTls && !insecureInput.checked) {
          errorEl.textContent = '此配置关闭了证书校验：请先阅读风险说明并勾选单独的确认';
          errorEl.hidden = false;
          submitBtn.disabled = false;
          return;
        } else if (!normLabel.hidden && !normInput.checked) {
          errorEl.textContent = '请先勾选上面的确认';
          errorEl.hidden = false;
          submitBtn.disabled = false;
          return;
        }
        const ticket = pendingTicket;
        const bindBody = pendingNormalization
          ? { vpn_configuration_id: ticket, acknowledge_normalization: true }
          : { vpn_configuration_id: ticket };
        if (pendingInsecureTls) bindBody.acknowledge_insecure_tls = true;
        try {
          await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/vpn`, 'POST', bindBody);
        } catch (bindErr) {
          resetTicket();
          throw bindErr;
        }
        showNotice(`已为「${vm.name}」设置代理节点，下次启动生效`);
        close();
        await refresh(true);
      } catch (err) {
        inspectToken = null;
        if (err && err.details && (Array.isArray(err.details.issues) || err.details.requires_subset_selection)) {
          let details = err.details;
          if (details.requires_subset_selection && (!Array.isArray(details.nodes) || !details.nodes.length)) {
            try {
              const insp = await req('/api/preinstall/vpn/inspect', 'POST', { submission });
              if (insp && typeof insp === 'object') details = insp;
            } catch (_) {
              // Keep existing details from validate failure cleanly.
            }
          }
          renderVpnDiagnostics(details);
          errorEl.textContent = details.requires_subset_selection
            ? '当前 YAML 超过 16 个节点，请在上方勾选最多 16 个节点后再次点「检查并保存」。'
            : '配置检查未通过，请查看上方逐项诊断提示并修正后重试。';
        } else {
          const code = typeof err?.code === 'string' ? err.code : '';
          errorEl.textContent = Object.hasOwn(VPN_ISSUE_MESSAGES, code)
            ? VPN_ISSUE_MESSAGES[code]
            : (Object.hasOwn(ERROR_HINTS, code) ? ERROR_HINTS[code] : '设置代理节点失败，请核对配置路径、字段与权限后重试。');
        }
        errorEl.hidden = false;
        submitBtn.disabled = false;
      }
    });
    inspectBtn.addEventListener('click', async () => {
      errorEl.hidden = true;
      let submission;
      try {
        submission = buildSubmission();
      } catch (err) {
        errorEl.textContent = err.message;
        errorEl.hidden = false;
        return;
      }
      inspectBtn.disabled = true;
      try {
        const body = { submission };
        if (Array.isArray(selectedIndices) && selectedIndices.length) {
          body.selected_indices = selectedIndices;
        }
        const insp = await req('/api/preinstall/vpn/inspect', 'POST', body);
        if (typeof insp.inspect_token === 'string') inspectToken = insp.inspect_token;
        renderVpnDiagnostics(insp);
      } catch (err) {
        inspectToken = null;
        const code = typeof err?.code === 'string' ? err.code : '';
        errorEl.textContent = Object.hasOwn(VPN_ISSUE_MESSAGES, code)
          ? VPN_ISSUE_MESSAGES[code]
          : '无法检查指定的本地 YAML 文件或配置内容。';
        errorEl.hidden = false;
      } finally {
        inspectBtn.disabled = false;
      }
    });
    dialog.showModal();
    pathInput.focus();
  }

  function openSharesModal(vm) {
    const host = hostName();
    const { dialog, form, close } = buildDialogShell(
      `「${vm.name}」的共享文件夹`,
      `把 ${host} 上的文件夹共享给这台电脑，在电脑里的位置是 /mnt/shared/<名称>。不会在 ${host} 上新建或删除文件夹；改动下次启动时生效。`,
    );

    const draft = (Array.isArray(vm.shares) ? vm.shares : []).map((s) => ({
      id: s.id || undefined,
      name: s.name,
      path: s.path,
      read_only: Boolean(s.read_only),
      enabled: s.enabled !== false,
      invalid: Boolean(s.invalid),
    }));
    const snapshot = (list) => JSON.stringify(list.map((s) => [s.name, s.path, s.read_only, s.enabled]));
    const original = snapshot(draft);
    const originalRW = new Set(draft.filter((s) => s.enabled && !s.read_only && !s.invalid).map((s) => `${s.path}\0${s.name}`));

    const listEl = el('div', 'debian-share-list');
    const writeWarn = el('div', 'write-warning');
    writeWarn.hidden = true;
    const ackLabel = el('label', 'checkbox-label');
    const ackInput = el('input', '');
    ackInput.type = 'checkbox';
    ackLabel.append(ackInput, el('span', '', '我明白风险，允许这台电脑写入新加的读写文件夹'));
    writeWarn.append(
      el('strong', '', `读写权限下，这台电脑可以修改和删除这个 ${host} 文件夹里的文件`),
      el('p', '', '不要共享放密钥、系统文件或虚拟机镜像的文件夹。'),
      ackLabel,
    );

    const dirtyNote = el('p', 'form-note debian-dirty-note', '有还没保存的更改');
    dirtyNote.hidden = true;
    const errorEl = el('p', 'form-error', '');
    errorEl.hidden = true;
    errorEl.setAttribute('role', 'alert');
    const footer = el('div', 'modal-footer');
    const cancelBtn = el('button', 'button button-secondary', '取消');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', close);
    const saveBtn = el('button', 'button button-primary', '保存');
    saveBtn.type = 'submit';
    footer.append(cancelBtn, saveBtn);

    function needsWriteAck() {
      return draft.some((s) => s.enabled && !s.read_only && !originalRW.has(`${s.path}\0${s.name}`));
    }

    function renderDraft() {
      listEl.replaceChildren();
      if (!draft.length) {
        listEl.append(el('p', 'form-note', '还没有共享任何文件夹。'));
      }
      draft.forEach((item, idx) => {
        const row = el('div', `debian-share-row${item.invalid ? ' invalid' : ''}`);
        const info = el('div', 'debian-share-info');
        const suffix = item.invalid ? ` · ${host} 上的文件夹不见了，请移除` : (item.enabled ? '' : ' · 已停用');
        info.append(
          el('strong', '', `${item.name} · ${item.read_only ? '只读' : '读写'}${suffix}`),
          el('span', 'debian-share-path', `${item.path} → /mnt/shared/${item.name}`),
        );
        const rowActions = el('div', 'debian-share-row-actions');
        if (!item.invalid) {
          rowActions.append(
            btn(item.read_only ? '改为读写' : '改为只读', 'button button-secondary', () => { item.read_only = !item.read_only; renderDraft(); }),
            btn(item.enabled ? '停用' : '启用', 'button button-secondary', () => { item.enabled = !item.enabled; renderDraft(); }),
          );
        }
        rowActions.append(btn('移除', 'button button-secondary', () => { draft.splice(idx, 1); renderDraft(); }));
        row.append(info, rowActions);
        listEl.append(row);
      });
      const needAck = needsWriteAck();
      writeWarn.hidden = !needAck;
      if (!needAck) ackInput.checked = false;
      const dirty = snapshot(draft) !== original;
      dirtyNote.hidden = !dirty;
      saveBtn.disabled = !dirty;
      saveBtn.textContent = dirty ? '保存更改' : '保存';
    }

    const addSection = el('div', 'debian-share-add');
    addSection.append(el('h3', '', '加一个文件夹'));
    const pathF = fieldNode({
      name: 'share-path',
      label: `${host} 上的文件夹路径`,
      placeholder: isWindowsHost() ? 'C:\\Users\\你的用户名\\Projects\\app' : '/Users/你的用户名/Projects/app',
      required: false,
      hint: isWindowsHost() ? '可点下方“选择文件夹…”，或手动填写绝对路径。' : '可点下方“选择文件夹…”，或在 Finder 选中按 ⌥⌘C 复制路径。',
    });
    const pickDirBtn = btn('选择文件夹…', 'button button-secondary', async () => {
      pickDirBtn.disabled = true;
      addError.hidden = true;
      try {
        const picked = await req('/api/debian/pick-directory', 'POST', {});
        if (!picked.cancelled && picked.path) {
          pathF.input.value = picked.path;
        }
      } catch (err) {
        addError.textContent = err.message;
        addError.hidden = false;
      } finally {
        pickDirBtn.disabled = false;
      }
    });
    pathF.wrap.append(pickDirBtn);
    const nameF = fieldNode({ name: 'share-name', label: '名称（留空就用文件夹名）', placeholder: '例如 project', required: false });
    const modeField = el('div', 'field');
    const modeLabel = el('label', '', '权限');
    const modeSelect = el('select', '');
    modeSelect.id = `debian-share-mode-${Math.random().toString(36).slice(2, 8)}`;
    modeLabel.htmlFor = modeSelect.id;
    const optRo = el('option', '', '只读：电脑里只能看');
    optRo.value = 'ro';
    const optRw = el('option', '', `读写：电脑里能修改和删除 ${host} 上的文件`);
    optRw.value = 'rw';
    modeSelect.append(optRo, optRw);
    modeField.append(modeLabel, modeSelect);
    const addError = el('p', 'form-error', '');
    addError.hidden = true;
    const addBtn = btn('加入列表', 'button button-secondary', () => {
      addError.hidden = true;
      const p = pathF.input.value.trim();
      let n = nameF.input.value.trim();
      if (!p) {
        addError.textContent = '请先填写文件夹路径';
        addError.hidden = false;
        return;
      }
      if (isWindowsHost() && /^[A-Za-z]:[\\/]*$/.test(p)) {
        addError.textContent = '不能共享整个磁盘根目录，请选择具体项目子文件夹';
        addError.hidden = false;
        return;
      }
      if (!n) {
        n = (p.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || '')
          .replace(/[^A-Za-z0-9_-]+/g, '-')
          .replace(/^[^A-Za-z0-9]+|-+$/g, '')
          .slice(0, 40);
      }
      if (!n) {
        addError.textContent = '文件夹名不含可用的英文字母或数字，请手动填写英文名称（仅支持 A-Z、a-z、0-9、-、_）';
        addError.hidden = false;
        return;
      }
      draft.push({ name: n, path: p, read_only: modeSelect.value !== 'rw', enabled: true, invalid: false });
      pathF.input.value = '';
      nameF.input.value = '';
      modeSelect.value = 'ro';
      renderDraft();
    });
    addSection.append(pathF.wrap, nameF.wrap, modeField, addError, addBtn);

    form.append(listEl, addSection, writeWarn, dirtyNote, errorEl, footer);
    renderDraft();

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      errorEl.hidden = true;
      if (draft.some((s) => s.invalid)) {
        errorEl.textContent = '请先移除已经不见了的文件夹，再保存';
        errorEl.hidden = false;
        return;
      }
      if (needsWriteAck() && !ackInput.checked) {
        errorEl.textContent = '请先勾选读写风险确认';
        errorEl.hidden = false;
        return;
      }
      saveBtn.disabled = true;
      try {
        const sharesPayload = draft.map((s) => {
          const item = { name: s.name, path: s.path, read_only: s.read_only, enabled: s.enabled };
          if (s.id) item.id = s.id;
          return item;
        });
        await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/shares`, 'POST', {
          shares: sharesPayload,
          acknowledge_write: needsWriteAck() ? ackInput.checked : false,
        });
        showNotice('共享文件夹已保存，下次启动生效');
        close();
        await refresh(true);
      } catch (err) {
        errorEl.textContent = err.message || '保存失败';
        errorEl.hidden = false;
        saveBtn.disabled = false;
      }
    });
    dialog.showModal();
  }

  // ---------- rendering ----------

  function chipFor(vm) {
    if (vm.state === 'orphaned') return el('span', 'chip missing', '有残留进程');
    if (vm.state === 'unknown') return el('span', 'chip missing', '出错了');
    if (vm.upgrade_recovery_required) {
      const m = vm.upgrade_recovery_mode;
      if (m === 'cleanup_commit') return el('span', 'chip suspended', '升级已完成 · 待清理临时备份');
      if (m === 'cleanup_rollback') return el('span', 'chip suspended', '已回滚 · 待清理残留备份');
      if (m === 'manual_inspection_commit') return el('span', 'chip missing', '升级已提交 · 备份待核查');
      if (m === 'manual_inspection') return el('span', 'chip missing', '升级事务异常 · 已锁定');
      return el('span', 'chip missing', '升级未完成 · 需要恢复');
    }
    if (vm.maintenance_mode === 'upgrade-claude') {
      const ph = vm.claude_upgrade?.phase;
      const lbl = (typeof ph === 'string' && Object.hasOwn(UPGRADE_PHASE_LABELS, ph))
        ? UPGRADE_PHASE_LABELS[ph]
        : '正在准备';
      return el('span', 'chip suspended', `正在升级 Claude · ${lbl}`);
    }
    if (vm.state === 'running') {
      if (vm.headless_effective) return el('span', 'chip running', '运行中 · 无桌面后台（不可交互）');
      return el('span', 'chip running', vm.vnc_ready ? '运行中' : '运行中 · 桌面还在启动');
    }
    if (vm.state === 'starting') return el('span', 'chip suspended', '正在启动');
    if (vm.state === 'stopping') return el('span', 'chip suspended', '正在关机');
    return el('span', 'chip', '已关机');
  }

  // Packet counters are deliberately not shown: the launcher rewrites them every 3 s, they count
  // dropped packets in both directions (not "connections"), and showing them forced a card rebuild.
  function networkLine(vm) {
    const line = el('p', 'debian-card-line');
    const active = vm.state === 'running' || vm.state === 'starting' || vm.state === 'stopping';
    const rt = vm.network?.runtime_mode;
    if (active && rt === 'offline') {
      line.append(el('span', 'debian-line-label', '网络'), el('span', '', '离线（这次启动没有联网）'));
      return line;
    }
    if ((active && rt === 'protected') || (!active && vm.vpn_configured)) {
      line.append(el('span', 'debian-line-label', '网络'), el('span', '', '经代理节点'));
      return line;
    }
    line.classList.add('is-warn');
    line.append(el('span', 'debian-line-label', '网络'), el('span', '', '未设置，启动后不能上网'));
    if (vm.state === 'stopped') {
      line.append(btn('设置代理节点', 'text-button', () => openBindVPNModal(latestVM(vm)), { disabled: busy, key: vk(vm.name, 'net-inline') }));
    }
    return line;
  }

  function passwordLine(vm) {
    if (
      vm.state === 'unknown'
      || vm.state === 'orphaned'
      || vm.headless_effective
      || vm.maintenance_mode === 'upgrade-claude'
      || vm.upgrade_recovery_required
    ) {
      if (revealedPasswords.has(vm.name)) hideRevealedPassword(vm.name);
      return null;
    }
    const shown = revealedPasswords.get(vm.name) || '';
    const line = el('p', 'debian-card-line debian-password-line');
    line.append(el('span', 'debian-line-label', '密码'));
    line.append(el('code', 'debian-password-value', shown || '••••••••'));
    line.append(btn(shown ? '隐藏' : '显示密码', 'text-button', () => handleTogglePassword(latestVM(vm)), {
      disabled: busy || Boolean(pollError),
      key: vk(vm.name, 'pw-toggle'),
    }));
    line.append(btn('一键复制', 'text-button', () => handleCopyPassword(latestVM(vm)), {
      disabled: busy || Boolean(pollError),
      key: vk(vm.name, 'pw-copy'),
    }));
    return line;
  }

  // Card clipboard summary. clipboard_mode_effective (new launchers) wins over the legacy
  // on/off clipboard_effective; a tightened mode is already enforced by the host viewer.
  function clipTextFor(vm) {
    if (vm.clipboard_applicable === false) return '剪贴板：无桌面后台模式未启用';
    const mode = clipModeOf(vm);
    const clipOn = mode !== 'off';
    const running = vm.state === 'running';
    const setLabel = CLIPBOARD_SET_LABELS[mode];
    const effMode = CLIPBOARD_MODES.includes(vm.clipboard_mode_effective) ? vm.clipboard_mode_effective : null;
    const eff = vm.clipboard_effective;
    if (running && effMode === null && (eff === null || eff === undefined)) {
      return `剪贴板：${setLabel}（本次启动状态未知，重启后生效）`;
    }
    if (running && effMode !== null && effMode !== mode) {
      return CLIPBOARD_MODES.indexOf(mode) < CLIPBOARD_MODES.indexOf(effMode)
        ? `剪贴板：${setLabel}（重新打开桌面即按新模式连接，客机侧重启后生效）`
        : `剪贴板：${setLabel}（重启后生效）`;
    }
    if (running && effMode === null && eff !== clipOn) return `剪贴板：${setLabel}（重启后生效）`;
    if (running && !clipOn && vm.clipboard_guest_enforced === false) return '剪贴板：已关闭（客机侧未能强制，仅宿主机查看器拦截）';
    if (running && !clipOn && vm.clipboard_guest_enforced === null) return '剪贴板：已关闭（客机侧强制状态未知，由宿主机查看器拦截）';
    if (mode === 'host_to_guest') {
      if (running && vm.clipboard_guest_enforced === false) {
        return '剪贴板：仅宿主→客机（客机侧未能强制，仅由本 App 的桌面窗口拦截；第三方 VNC 客户端不受保护）';
      }
      return '剪贴板：仅宿主→客机（可粘贴进客机，客机内容不会回写宿主机）';
    }
    return clipOn ? '剪贴板：已开启（客机可读写宿主机剪贴板）' : '剪贴板：已关闭';
  }

  function richWarningLine(vm) {
    const msg = richWarnings.get(vm.name);
    if (!msg) return null;
    const line = el('p', 'debian-card-line is-warn debian-rich-warning');
    line.setAttribute('role', 'status');
    line.append(el('span', '', msg));
    if (clipModeOf(vm) === 'bidirectional' && vm.state !== 'unknown' && vm.state !== 'orphaned') {
      line.append(btn('改为仅宿主→客机', 'text-button', () => handleAdoptHostToGuest(latestVM(vm)), {
        disabled: busy || Boolean(pollError),
        key: vk(vm.name, 'rich-adopt'),
      }));
    }
    line.append(btn('知道了', 'text-button', () => dismissRichWarning(vm), { key: vk(vm.name, 'rich-dismiss') }));
    return line;
  }

  function sharesLine(vm) {
    const shares = Array.isArray(vm.shares) ? vm.shares : [];
    if (!shares.length) return null;
    const line = el('p', 'debian-card-line');
    line.append(el('span', 'debian-line-label', '共享'));
    const wrap = el('span', 'debian-share-chips');
    for (const s of shares) {
      if (s.invalid) wrap.append(el('span', 'debian-share-chip invalid', `${s.name}（文件夹不见了）`));
      else wrap.append(el('span', `debian-share-chip${s.read_only ? '' : ' rw'}`, `${s.name}（${s.read_only ? '只读' : '读写'}${s.enabled === false ? ' · 已停用' : ''}）`));
    }
    line.append(wrap);
    return line;
  }

  // A menu item that opens a dialog (or starts a busy action) hands focus back to the menu's
  // toggle afterwards: the item itself is hidden once the menu folds.
  function runFromMenu(menu, toggleKey, onClick) {
    menu.open = false;
    returnFocusKey = toggleKey;
    onClick();
    setTimeout(() => { returnFocusKey = ''; }, 0);
  }

  function menuFor(vm, items) {
    const key = vk(vm.name, 'menu');
    const toggleKey = vk(vm.name, 'menu:toggle');
    const menu = el('details', 'debian-menu');
    menu.dataset.dk = key;
    const summary = el('summary', 'button button-secondary debian-menu-toggle', '⋯');
    summary.setAttribute('aria-label', `「${vm.name}」的更多操作`);
    summary.dataset.dk = toggleKey;
    const panel = el('div', 'debian-menu-panel');
    panel.setAttribute('role', 'menu');
    let lastDanger = null;
    for (const it of items) {
      if (it.danger && lastDanger === false) panel.append(el('hr', 'debian-menu-sep'));
      const b = btn(it.label, `debian-menu-item${it.danger ? ' danger' : ''}`, () => runFromMenu(menu, toggleKey, it.onClick),
        { disabled: it.disabled || busy, key: vk(vm.name, `menu:item:${it.label}`), title: it.title || '' });
      b.setAttribute('role', 'menuitem');
      panel.append(b);
      lastDanger = Boolean(it.danger);
    }
    menu.append(summary, panel);
    return menu;
  }

  function handleToggleClipboard(vm) {
    const nextEnabled = vm.clipboard_enabled === false;
    return withBusy(async () => {
      const res = await req(`/api/debian/vms/${encodeURIComponent(vm.name)}/clipboard`, 'POST', { enabled: nextEnabled });
      if (!nextEnabled) richWarnings.delete(vm.name);
      rememberRichWarning(vm.name, res.rich_clipboard_warning);
      showNotice(res.message || (nextEnabled ? '已开启双向剪贴板（开机自启）' : '已关闭双向剪贴板'));
    }, vm);
  }

  function formatCompVer(label, comp) {
    if (!comp || comp.status === 'skipped') return null;
    if (comp.status === 'updated') {
      if (comp.before && comp.after) return `${label} ${comp.before} → ${comp.after}`;
      if (comp.after) return `${label} 已更新至 ${comp.after}`;
      return `${label} 已更新`;
    }
    if (comp.status === 'already_latest') {
      return comp.after ? `${label} ${comp.after}（最新）` : `${label} 已是最新`;
    }
    return `${label} 更新失败`;
  }

  function upgradeSummaryLine(vm) {
    if (vm.upgrade_recovery_required || vm.maintenance_mode === 'upgrade-claude') return null;
    const cu = vm.claude_upgrade;
    if (!cu || cu.active || !cu.result_id) return null;
    if (dismissedUpgradeResults.get(vm.name) === cu.result_id) return null;

    let text = '';
    let isWarn = false;
    if (cu.overall_status === 'ok') {
      const parts = [formatCompVer('桌面端', cu.desktop), formatCompVer('命令行', cu.cli)].filter(Boolean);
      text = `Claude 升级完成：${parts.join(' · ')}`;
    } else if (cu.overall_status === 'already_latest') {
      const parts = [formatCompVer('桌面端', cu.desktop), formatCompVer('命令行', cu.cli)].filter(Boolean);
      text = `Claude 已是最新版本：${parts.join(' · ')}`;
    } else if (cu.overall_status === 'partial') {
      const dPart = formatCompVer('桌面端', cu.desktop) || '桌面端已就绪';
      text = `Claude 部分升级完成（${dPart}），命令行更新失败，可稍后单独重试命令行升级`;
      isWarn = true;
    } else {
      isWarn = true;
      const reason = (cu.error_code && Object.hasOwn(UPGRADE_ERROR_LABELS, cu.error_code))
        ? UPGRADE_ERROR_LABELS[cu.error_code]
        : '升级未完成';
      const rbSuffix = cu.disk_outcome === 'rolled_back'
        ? '，已自动回滚至升级前状态'
        : (cu.disk_outcome === 'rollback_failed' || cu.disk_outcome === 'recovery_required'
          ? '，磁盘恢复未完成，请按提示恢复'
          : '');
      text = `上次 Claude 升级失败（${reason}）${rbSuffix}`;
    }

    const line = el('p', `debian-card-line${isWarn ? ' is-warn' : ''} debian-upgrade-summary`);
    line.setAttribute('role', 'status');
    line.append(el('span', '', text));
    line.append(btn('知道了', 'text-button', () => {
      dismissedUpgradeResults.set(vm.name, cu.result_id);
      render();
    }, { key: vk(vm.name, 'upgrade-dismiss') }));
    return line;
  }

  function actionsFor(vm) {
    const row = el('div', 'debian-card-actions');
    const k = (a) => vk(vm.name, a);
    const dis = busy || Boolean(pollError);
    const shareItem = { label: '共享文件夹', onClick: () => openSharesModal(latestVM(vm)) };
    const clipOn = vm.clipboard_enabled !== false;
    const clipItem = {
      label: clipOn ? '关闭剪贴板同步' : '开启剪贴板同步',
      onClick: () => handleToggleClipboard(latestVM(vm)),
    };
    const clipModeItem = { label: '剪贴板模式…', onClick: () => openClipboardModeModal(latestVM(vm)) };
    const preflightItem = { label: '运行前自检', onClick: () => handlePreflight(latestVM(vm)) };
    const upgradeItem = { label: '升级 Claude…', onClick: () => handleUpgradeClaude(latestVM(vm)) };
    const inReservation = isStartingReservation(vm);
    const forceBlocked = inReservation || (vm.maintenance_mode === 'upgrade-claude' && vm.can_force_stop === false);
    const forceItem = {
      label: vm.maintenance_mode === 'upgrade-claude' ? '中止并回滚' : '强制停止',
      danger: true,
      disabled: forceBlocked,
      title: forceBlocked ? '当前阶段暂不可强制停止，请稍候' : '',
      onClick: () => handleForceStop(latestVM(vm)),
    };

    // CR-M02: Orphaned/unknown process state MUST be handled BEFORE upgrade transaction recovery
    // (recover-upgrade requires vm.state === 'stopped').
    if (vm.state === 'orphaned') {
      row.append(btn('强制停止残留进程', 'button button-danger', () => handleRecover(latestVM(vm)), { disabled: dis, key: k('primary') }));
      row.append(menuFor(vm, [
        { label: '复制错误信息', onClick: () => handleCopyError(latestVM(vm)) },
        preflightItem,
        ...(vm.upgrade_recovery_required ? [{ label: '导出故障清单', onClick: () => handleExportUserData(latestVM(vm)) }] : [shareItem]),
      ]));
    } else if (vm.state === 'unknown') {
      // 'unknown': the backend refuses start, delete, recover-upgrade, and force-stop in this state.
      row.append(btn('复制错误信息', 'button button-primary', () => handleCopyError(latestVM(vm)), { key: k('primary') }));
      row.append(menuFor(vm, [
        preflightItem,
        ...(vm.upgrade_recovery_required ? [{ label: '导出故障清单', onClick: () => handleExportUserData(latestVM(vm)) }] : [shareItem]),
      ]));
    } else if (vm.upgrade_recovery_required) {
      const m = vm.upgrade_recovery_mode || 'rollback_or_recover';
      const label = m === 'cleanup_commit'
        ? '清理升级临时备份'
        : (m === 'cleanup_rollback'
          ? '清理残留备份'
          : (m === 'manual_inspection_commit'
            ? '查看提交清理异常'
            : (m === 'manual_inspection' ? '查看事务锁定原因' : '恢复升级前磁盘')));
      const cls = m === 'rollback_or_recover' ? 'button button-danger' : 'button button-primary';
      row.append(btn(label, cls, () => handleRecoverUpgrade(latestVM(vm)), { disabled: dis, key: k('primary') }));
      row.append(menuFor(vm, [preflightItem, { label: '导出故障清单', onClick: () => handleExportUserData(latestVM(vm)) }]));
    } else if (vm.maintenance_mode === 'upgrade-claude') {
      row.append(btn('正在升级 Claude…', 'button button-primary', () => {}, { disabled: true, key: k('primary') }));
      row.append(menuFor(vm, [forceItem]));
    } else if (vm.state === 'stopped') {
      row.append(btn('启动', 'button button-primary', () => handleStart(latestVM(vm)), { disabled: dis, key: k('primary') }));
      row.append(menuFor(vm, [
        { label: '无桌面后台启动（不可交互）…', onClick: () => handleStartHeadless(latestVM(vm)) },
        upgradeItem,
        { label: vm.vpn_configured ? '更换代理节点' : '设置代理节点', onClick: () => openBindVPNModal(latestVM(vm)) },
        shareItem,
        clipItem,
        clipModeItem,
        preflightItem,
        { label: '导出故障清单', onClick: () => handleExportUserData(latestVM(vm)) },
        { label: '删除', danger: true, onClick: () => handleDelete(latestVM(vm)) },
      ]));
    } else if (vm.state === 'running') {
      if (vm.headless_effective) {
        row.append(btn('关机', 'button button-primary', () => handleShutdown(latestVM(vm)), { disabled: dis, key: k('shutdown') }));
      } else {
        row.append(btn('打开桌面', 'button button-primary', () => handleOpenDesktop(latestVM(vm)), { disabled: dis, key: k('primary') }));
        row.append(btn('关机', 'button button-secondary', () => handleShutdown(latestVM(vm)), { disabled: dis, key: k('shutdown') }));
      }
      row.append(menuFor(vm, [
        upgradeItem,
        shareItem,
        clipItem,
        clipModeItem,
        preflightItem,
        forceItem,
      ]));
    } else if (vm.state === 'starting' || vm.state === 'stopping') {
      row.append(btn(vm.state === 'starting' ? '正在启动…' : '正在关机…', 'button button-primary', () => {}, { disabled: true, key: k('primary') }));
      if (vm.state === 'stopping' && isStoppingProlonged(vm)) {
        row.append(btn('重试关机', 'button button-secondary', () => handleShutdown(latestVM(vm)), { disabled: dis, key: k('shutdown') }));
      }
      row.append(menuFor(vm, vm.state === 'starting' ? [shareItem, forceItem] : [forceItem]));
    }
    return row;
  }

  // Only the fields a card actually shows. Anything else in /api/debian/state (packet counters,
  // flows, VNC ports …) must not trigger a rebuild, or buttons get replaced under the pointer.
  function cardModel(vm) {
    const shares = Array.isArray(vm.shares) ? vm.shares : [];
    const cu = vm.claude_upgrade || null;
    return JSON.stringify([
      vm.name, vm.state, Boolean(vm.vnc_ready), Boolean(vm.headless_effective), Boolean(vm.headless_ready), vm.cpu, vm.memory_gib, gib(vm.allocated_mib),
      vm.maintenance_mode || null, Boolean(vm.upgrade_recovery_required), vm.upgrade_recovery_mode || null, vm.can_force_stop !== false,
      cu ? [
        Boolean(cu.active), cu.result_id || null, cu.phase || null, cu.overall_status || null, cu.disk_outcome || null,
        cu.error_code || null,
        cu.desktop ? [cu.desktop.status, cu.desktop.before, cu.desktop.after] : null,
        cu.cli ? [cu.cli.status, cu.cli.before, cu.cli.after] : null,
      ] : null,
      dismissedUpgradeResults.get(vm.name) || null,
      Boolean(vm.vpn_configured), vm.network?.runtime_mode || null,
      vm.clipboard_enabled !== false, vm.clipboard_applicable !== false, vm.clipboard_effective ?? null, vm.clipboard_guest_enforced ?? null,
      vm.clipboard_mode ?? null, vm.clipboard_mode_effective ?? null, richWarnings.get(vm.name) || '',
      Boolean(vm.stale_helper_binary),
      shares.map((s) => [s.id || null, s.name, s.path, Boolean(s.read_only), s.enabled !== false, Boolean(s.invalid)]),
      vm.last_error || null,
      revealedPasswords.get(vm.name) || '',
      isStartingReservation(vm),
      isStoppingProlonged(vm),
    ]);
  }

  function renderCard(vm) {
    const isErrCard = vm.state === 'unknown' || vm.state === 'orphaned' || (vm.upgrade_recovery_required && vm.upgrade_recovery_mode === 'rollback_or_recover');
    const card = el('article', `debian-card${isErrCard ? ' is-error' : ''}`);
    card.id = `debian-card-${slug(vm.name)}`;
    card.setAttribute('aria-label', vm.name);

    const head = el('div', 'debian-card-head');
    const titleWrap = el('div', 'debian-card-titles');
    titleWrap.append(el('h3', 'debian-card-title', vm.name), el('span', 'debian-card-tag', 'Linux 轻量'));
    head.append(titleWrap, chipFor(vm));
    card.append(head);

    const clipText = clipTextFor(vm);
    card.append(el('p', 'debian-card-facts', `${vm.cpu} 核 · ${vm.memory_gib} GiB 内存 · 已用 ${gib(vm.allocated_mib)} · ${clipText}`));
    const rw = richWarningLine(vm);
    if (rw) card.append(rw);
    const usl = upgradeSummaryLine(vm);
    if (usl) card.append(usl);
    card.append(networkLine(vm));
    const pl = passwordLine(vm);
    if (pl) card.append(pl);
    const sl = sharesLine(vm);
    if (sl) card.append(sl);
    if (vm.stale_helper_binary) {
      card.append(el('p', 'debian-card-facts muted', '提示：本机 Xcode 命令行工具不可用，当前以旧版辅助引擎运行；运行 xcode-select --install 并重启此电脑后可启用新版磁盘缓存。'));
    }

    if (vm.state === 'orphaned') {
      const box = el('div', 'debian-card-error');
      box.append(
        el('strong', '', '这台电脑的主控进程已退出，但还有残留进程占用运行锁。'),
        el('span', '', vm.last_error || ''),
        el('span', 'debian-card-error-next', vm.upgrade_recovery_required
          ? '下一步：先点击下方「强制停止残留进程」回收残留进程，关机后再继续处理未完成的升级事务。'
          : '下一步：点击下方「强制停止残留进程」清理后再启动或删除。'),
      );
      card.append(box);
    } else if (vm.state === 'unknown') {
      const box = el('div', 'debian-card-error');
      box.append(
        el('strong', '', '这台电脑的状态不对劲（可能上次没有正常退出）。为了安全，暂时不能启动或删除。'),
        el('span', '', vm.last_error || ''),
        el('span', 'debian-card-error-next', '下一步：点「复制错误信息」，发到交流群或 GitHub 问题区。'),
      );
      card.append(box);
    } else if (vm.upgrade_recovery_required) {
      const m = vm.upgrade_recovery_mode || 'rollback_or_recover';
      const isDangerBox = m === 'rollback_or_recover' || m === 'manual_inspection' || m === 'manual_inspection_commit';
      const box = el('div', isDangerBox ? 'debian-card-error' : 'debian-card-line is-warn');
      if (m === 'cleanup_commit') {
        box.append(el('span', '', '升级已提交完成，仅剩升级前临时备份待清理。点击下方「清理升级临时备份」后即可正常启动。'));
      } else if (m === 'cleanup_rollback') {
        box.append(el('span', '', '磁盘已恢复至升级前状态，仅剩残留临时快照待清理。点击下方「清理残留备份」即可正常启动。'));
      } else if (m === 'manual_inspection_commit') {
        box.append(
          el('strong', '', '新版 Claude 升级已提交，但临时备份校验未通过（绝不回滚新版磁盘）。'),
          el('span', 'debian-card-error-next', '下一步：点击下方「查看提交清理异常」并导出故障清单，人工核查备份后处理。'),
        );
      } else if (m === 'manual_inspection') {
        box.append(
          el('strong', '', '升级事务记录损坏或存在未验证归属的恢复点，已锁定保护以防误删。'),
          el('span', 'debian-card-error-next', '下一步：点击下方「查看事务锁定原因」并导出故障清单，人工核查后处理。'),
        );
      } else {
        box.append(
          el('strong', '', '上次 Claude 原地升级未完成，磁盘恢复尚未确认，已锁定普通启动。'),
          el('span', 'debian-card-error-next', '下一步：点击下方「恢复升级前磁盘」安全回滚或核验恢复点。'),
        );
      }
      card.append(box);
    } else if (vm.state === 'stopping' && isStoppingProlonged(vm)) {
      const warn = el('p', 'debian-card-line is-warn', '关机耗时较长：可以点「重试关机」，或在「⋯」里选择「强制停止」。');
      card.append(warn);
    } else if (vm.last_error) {
      card.append(el('p', 'debian-card-error', vm.last_error));
    }

    card.append(actionsFor(vm));
    return card;
  }

  function stepItem(num, title, text, state) {
    const li = el('li', `debian-step${state ? ` is-${state}` : ''}`);
    li.append(el('span', 'debian-step-num', state === 'done' ? '✓' : String(num)));
    const body = el('div', 'debian-step-body');
    body.append(el('strong', '', title));
    if (text) body.append(el('p', '', text));
    li.append(body);
    return { li, body };
  }

  function phaseLabel(phase, fallback = '正在准备') {
    return typeof phase === 'string' && Object.hasOwn(PHASES, phase) ? PHASES[phase] : fallback;
  }

  function buildFailed(f) {
    return Boolean(f.build && (f.build.phase === 'failed' || f.build.phase === 'interrupted' || f.build.phase === 'cancelled') && !f.building);
  }

  function buildProgress(f, prefix) {
    const pct = Number(f.build.progress || 0);
    const wrap = el('div', 'debian-build-progress');
    wrap.append(el('p', 'debian-step-progress-label', `${prefix}${phaseLabel(f.build.phase)}…（总体进度 ${pct}%）`));
    const prog = el('progress', 'debian-progress');
    prog.max = 100;
    prog.value = pct;
    wrap.append(prog);
    if (f.build.message) wrap.append(el('p', 'debian-step-progress-label', f.build.message));
    if (f.build.apt_mirror && f.build.apt_mirror !== 'official'
        && (f.build.apt_mirror_effective === 'inactive' || f.build.apt_mirror_effective === 'fallback')) {
      wrap.append(el('p', 'debian-step-progress-label', '提示：所选国内镜像未生效或已回退，当前改用 Debian 官方源继续构建。'));
    }
    wrap.append(btn('取消构建', 'button button-secondary', handleCancelGoldenBuild, { disabled: busy || Boolean(pollError), key: 'engine:cancel-build' }));
    return wrap;
  }

  function renderSetup(bar, f) {
    const box = el('div', 'debian-setup');
    box.append(el('h2', '', '三步得到一台独立的电脑'));
    const ol = el('ol', 'debian-steps');
    const failed = buildFailed(f);
    const s1 = stepItem(1, '准备运行环境', '自动下载并安装系统、桌面、Chromium 浏览器和 Claude，通常几分钟，取决于网速。', failed ? 'error' : 'current');
    if (f.building) {
      s1.body.append(buildProgress(f, ''));
    } else if (f.goldenOp) {
      const opText = f.goldenOp === 'prepare-import'
        ? '正在导入并校验系统模板，请稍候…'
        : '正在准备并校验运行组件（首次下载在慢速网络下可能需要 5–10 分钟）…';
      s1.body.append(el('p', 'debian-step-progress-label', opText));
    } else if (failed) {
      s1.body.append(el('p', 'debian-step-error', `上次准备${phaseLabel(f.build.phase, '未完成')}：${f.build.message || f.build.error || '原因未知'}`));
      const hint = f.build.phase !== 'cancelled' && typeof f.build.error === 'string' && Object.hasOwn(ERROR_HINTS, f.build.error)
        ? ERROR_HINTS[f.build.error]
        : '';
      if (hint) s1.body.append(el('p', 'debian-step-progress-label', `建议：${hint}`));
      const retryRow = el('div', 'debian-action-row');
      retryRow.append(
        btn('重新准备', 'button button-primary', handleBuildGolden, { disabled: busy || Boolean(pollError) || Boolean(f.goldenBusy), key: 'setup:build' }),
        btn('导出诊断日志', 'button button-secondary', () => window.GoldDiagnostics?.openDialog?.(), { disabled: Boolean(window.GoldDiagnostics?.isExporting?.()), key: 'setup:diag' }),
      );
      s1.body.append(retryRow);
    } else {
      s1.body.append(btn('开始准备', 'button button-primary', handleBuildGolden, { disabled: busy || Boolean(pollError) || Boolean(f.goldenBusy), key: 'setup:build' }));
    }
    ol.append(s1.li);
    ol.append(stepItem(2, '新建第一台电脑', '运行环境准备好以后，几秒就能建好一台。', '').li);
    ol.append(stepItem(3, '打开桌面，登录 Claude', '桌面里已经装好 Chromium 浏览器和 Claude。', '').li);
    box.append(ol);

    if (!isWindowsHost()) {
      const alt = el('p', 'debian-setup-alt');
      alt.append(el('span', '', '需要完整的 macOS？'), btn('新建 macOS 虚拟机（兼容，较慢）', 'text-button', () => openMacOSFlow(null), { key: 'setup:mac' }));
      box.append(alt);
    }
    bar.append(box);
  }

  function renderAdvancedMenu(f) {
    const key = 'engine:menu';
    const toggleKey = `${key}:toggle`;
    const menu = el('details', 'debian-menu debian-engine-menu');
    menu.dataset.dk = key;
    const summary = el('summary', 'button button-secondary debian-menu-toggle', '高级');
    summary.dataset.dk = toggleKey;
    const panel = el('div', 'debian-menu-panel');
    let status = '运行环境：读取失败';
    if (f) {
      const problems = [!f.goldenReady ? '系统模板没准备好' : '', f.missing.length ? `缺${f.missing.join('、')}` : ''].filter(Boolean);
      status = problems.length ? `运行环境：${problems.join('；')}` : '运行环境：正常';
    }
    panel.append(el('p', 'debian-menu-status', status));
    const appVersion = (document.getElementById('app-version')?.textContent || '').trim();
    const versions = [
      appVersion ? `Gold ${appVersion}` : '',
      f?.eng.debian_version ? `Debian ${f.eng.debian_version}` : '',
      f?.eng.mihomo_version ? `代理组件 ${f.eng.mihomo_version}` : '',
    ].filter(Boolean).join(' · ');
    if (versions) panel.append(el('p', 'debian-menu-status muted', versions));
    const tplFeat = f?.eng?.template?.features;
    if (tplFeat && tplFeat.apt_mirror && tplFeat.apt_mirror !== 'official'
        && (tplFeat.apt_mirror_effective === 'inactive' || tplFeat.apt_mirror_effective === 'fallback')) {
      panel.append(el('p', 'debian-menu-status muted', '上次构建所选国内镜像未生效，已自动回退官方源完成'));
    }
    const dis = busy || Boolean(f?.goldenBusy);
    const items = [];
    if (f?.goldenReady) items.push(['重新准备运行环境', handleBuildGolden]);
    items.push(
      ['导入已有的系统模板', handleImportGolden],
      ['检查运行环境', handlePrepareTools],
      ['清理下载缓存…', handleClearDownloadCache],
      ['升级前检查', handleUpgradePreflight],
      ['回退到上一代系统模板…', handleRollbackGolden],
      ['导出诊断日志', () => window.GoldDiagnostics?.openDialog?.()],
    );
    for (const [label, fn] of items) {
      panel.append(btn(label, 'debian-menu-item', () => runFromMenu(menu, toggleKey, fn), { disabled: dis, key: `${key}:${label}` }));
    }
    menu.append(summary, panel);
    return menu;
  }

  function renderSidebar(vms, known) {
    const nav = document.getElementById('debian-navigation');
    const total = document.getElementById('debian-total');
    if (total) total.textContent = known ? String(vms.length).padStart(2, '0') : '—';
    if (!nav) return;
    nav.replaceChildren();
    for (const vm of vms) {
      const selected = vm.name === selectedDebian;
      const item = btn('', selected ? 'nav-vm selected' : 'nav-vm', () => revealCard(vm.name), { key: `nav:${JSON.stringify(String(vm.name))}` });
      item.setAttribute('aria-current', String(selected));
      const dotState = vm.state === 'running' ? 'running' : ((vm.state === 'unknown' || vm.state === 'orphaned') ? 'error' : (vm.state === 'stopped' ? '' : 'suspended'));
      const dot = el('span', `nav-state ${dotState}`);
      dot.setAttribute('aria-hidden', 'true');
      item.append(el('span', 'nav-symbol', '▤'), el('span', 'nav-name', vm.name), dot);
      item.setAttribute('aria-label', `${vm.name}，${chipFor(vm).textContent}`);
      nav.append(item);
    }
  }

  function selectDebian(name) {
    if (name === selectedDebian) return;
    selectedDebian = name;
    window.dispatchEvent(new CustomEvent('debian-selection', { detail: name }));
    renderSidebar(lastData?.vms || [], Boolean(lastData));
  }

  window.addEventListener('macos-selection', () => selectDebian(null));

  function revealCard(name) {
    const card = document.getElementById(`debian-card-${slug(name)}`);
    if (!card) return;
    selectDebian(name);
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    card.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'center' });
    card.classList.add('is-highlight');
    setTimeout(() => card.classList.remove('is-highlight'), 1600);
    const primary = card.querySelector('.debian-card-actions .button-primary:not(:disabled)');
    if (primary) primary.focus({ preventScroll: true });
  }

  function syncTopButton() {
    // Creating a macOS VM must not depend on the Debian engine answering.
    const top = document.getElementById('debian-new-top');
    if (top) top.disabled = !currentToken() || busy;
  }

  function renderBar(bar, topMenu, ctx) {
    bar.replaceChildren();
    if (topMenu) topMenu.replaceChildren();
    if (!ctx.token) return;
    if (!lastData) {
      if (pollError) {
        bar.append(el('p', 'debian-engine-alert is-error', `读取轻量电脑的状态失败：${pollError}`));
        if (topMenu) topMenu.append(renderAdvancedMenu(null));
      }
      return;
    }
    const f = ctx.f;
    if (topMenu) topMenu.append(renderAdvancedMenu(f));
    if (pollError) bar.append(el('p', 'debian-engine-alert is-error', `状态同步中断，显示的可能不是最新状态：${pollError}`));

    if (!f.goldenReady && !ctx.vms.length) {
      renderSetup(bar, f);
      return;
    }
    const row = el('div', 'debian-engine-row');
    if (f.building) {
      const msg = el('div', 'debian-engine-alert');
      msg.append(buildProgress(f, f.goldenReady ? '正在重新准备运行环境：' : '正在准备运行环境：'));
      row.append(msg);
    } else if (f.goldenOp) {
      const opText = f.goldenOp === 'prepare-import'
        ? '正在导入并校验系统模板，请稍候…'
        : '正在准备并校验运行组件（首次下载在慢速网络下可能需要 5–10 分钟）…';
      row.append(el('div', 'debian-engine-alert', opText));
    } else if (!f.goldenReady) {
      // Existing computers stay visible even when the template is missing or unreadable.
      const msg = el('div', 'debian-engine-alert is-warn');
      msg.append(el('span', '', buildFailed(f)
        ? `运行环境上次没准备好：${f.build.message || f.build.error || '原因未知'}。已有的电脑照常显示，但暂时不能新建。`
        : '系统模板现在用不了（可能被删除或损坏）。已有的电脑照常显示，但暂时不能新建。'));
      msg.append(btn('准备运行环境', 'button button-secondary', handleBuildGolden, { disabled: busy || Boolean(pollError) || Boolean(f.goldenBusy), key: 'engine:build' }));
      row.append(msg);
    } else if (f.missing.length) {
      const msg = el('div', 'debian-engine-alert is-warn');
      msg.append(el('span', '', `运行环境缺少${f.missing.join('、')}，电脑可能启动不了。`));
      msg.append(btn('检查并修复', 'button button-secondary', handlePrepareTools, { disabled: busy || Boolean(pollError) || Boolean(f.goldenBusy), key: 'engine:fix' }));
      row.append(msg);
    }
    if (row.childElementCount) bar.append(row);
  }

  function renderList(list, ctx, rebuild) {
    if (rebuild) {
      list.replaceChildren();
      cardSigs.clear();
      if (!ctx.token || !lastData) return;
      if (!ctx.vms.length) {
        if (ctx.f.goldenReady) {
          const empty = el('div', 'debian-empty');
          empty.append(
            el('strong', '', '还没有电脑'),
            el('p', '', '几秒就能建好一台。建好后点「启动」，再点「打开桌面」。'),
            btn('新建第一台电脑', 'button button-primary', openCreateModal, { disabled: busy || Boolean(pollError), key: 'empty:create' }),
          );
          list.append(empty);
        }
        return;
      }
      for (const vm of ctx.vms) {
        list.append(renderCard(vm));
        cardSigs.set(vm.name, cardModel(vm));
      }
      return;
    }
    // Same set of computers in the same order: replace only the cards whose visible content changed.
    for (const vm of ctx.vms) {
      const sig = cardModel(vm);
      if (cardSigs.get(vm.name) === sig) continue;
      const old = document.getElementById(`debian-card-${slug(vm.name)}`);
      const fresh = renderCard(vm);
      if (old) old.replaceWith(fresh);
      else list.append(fresh);
      cardSigs.set(vm.name, sig);
    }
  }

  function render(force = false) {
    const bar = document.getElementById('debian-engine-bar');
    const list = document.getElementById('debian-vm-list');
    const topMenu = document.getElementById('debian-topbar-menu');
    if (!bar || !list) return;

    const token = Boolean(currentToken());
    const vms = Array.isArray(lastData?.vms) ? lastData.vms : [];
    if (selectedDebian !== null && !vms.some((vm) => vm.name === selectedDebian)) selectDebian(null);
    const f = lastData ? engineFlags() : null;
    const ctx = { token, vms, f };
    syncTopButton();

    const focusKey = document.activeElement?.dataset?.dk || '';
    const openMenus = new Set([...document.querySelectorAll('details[open][data-dk]')].map((d) => d.dataset.dk));

    const nSig = JSON.stringify([token, Boolean(lastData), vms.map((v) => [
      v.name, v.state, Boolean(v.vnc_ready), Boolean(v.headless_effective),
      v.maintenance_mode || null, Boolean(v.upgrade_recovery_required), v.upgrade_recovery_mode || null,
      v.claude_upgrade?.phase || null,
    ])]);
    if (force || nSig !== navSig) {
      navSig = nSig;
      renderSidebar(vms, token && Boolean(lastData));
    }

    const appVersion = (document.getElementById('app-version')?.textContent || '').trim();
    const bSig = JSON.stringify([token, Boolean(lastData), pollError, busy, appVersion, vms.length > 0, f && [
      f.goldenReady, f.missing, f.building, f.goldenOp, f.eng.debian_version || '', f.eng.mihomo_version || '',
      f.build ? [f.build.phase, f.build.progress, f.build.message, f.build.error, Boolean(f.build.active)] : null,
    ]]);
    if (force || bSig !== barSig) {
      barSig = bSig;
      renderBar(bar, topMenu, ctx);
    }

    const lSig = JSON.stringify([token, Boolean(lastData), busy, Boolean(pollError), Boolean(f?.goldenReady), vms.map((v) => v.name)]);
    const rebuild = force || lSig !== listSig;
    listSig = lSig;
    renderList(list, ctx, rebuild);

    for (const key of openMenus) {
      const d = findByKey(key);
      if (d && d.tagName === 'DETAILS') d.open = true;
    }
    restoreFocus(focusKey);
    syncTartGroup();
  }

  function syncStoppingTimers(vms) {
    const now = Date.now();
    const activeStopping = new Set();
    for (const vm of vms) {
      if (vm.state === 'stopping') {
        activeStopping.add(vm.name);
        if (!stoppingSince.has(vm.name)) stoppingSince.set(vm.name, now);
      }
    }
    for (const name of stoppingSince.keys()) {
      if (!activeStopping.has(name)) stoppingSince.delete(name);
    }
  }

  async function refresh(force = false) {
    if (!force && document.hidden) return;
    if (refreshInFlight) {
      if (!force) return refreshInFlight;
      await refreshInFlight;
    }
    if (!currentToken()) {
      render();
      return;
    }
    const seq = ++refreshSeq;
    const task = (async () => {
      try {
        const data = await req('/api/debian/state');
        if (seq !== refreshSeq) return;
        lastData = data;
        syncStoppingTimers(Array.isArray(data?.vms) ? data.vms : []);
        pollError = '';
      } catch (err) {
        if (seq !== refreshSeq) return;
        pollError = err.message || '无法刷新状态';
      }
      render();
    })();
    refreshInFlight = task;
    try {
      await task;
    } finally {
      if (refreshInFlight === task) refreshInFlight = null;
    }
  }

  // macOS (Tart) group.
  // - Hidden when there are no macOS VMs, no macOS job banner, and the Debian side answered fine
  //   (if the Debian side fails, the macOS create button must stay reachable).
  // - First data: open only if a macOS VM is running. After the user folds or opens it, their
  //   choice wins; a job banner that newly appears opens it once (banners can stay visible for good).
  let tartDecided = false;
  let tartUserChose = false;
  let lastJobVisible = false;
  function syncTartGroup() {
    syncPlatformCopy();
    const group = document.getElementById('tart-group');
    if (!group) return;
    const navLabel = document.querySelector('.nav-label-secondary');
    const nav = document.getElementById('vm-navigation');
    if (isWindowsHost()) {
      group.hidden = true;
      if (navLabel) navLabel.hidden = true;
      if (nav) nav.hidden = true;
      return;
    }
    if (!currentToken()) {
      group.hidden = false;
      if (navLabel) navLabel.hidden = false;
      if (nav) nav.hidden = false;
      if (!tartUserChose) group.open = false;
      return;
    }
    const total = parseInt((document.getElementById('vm-total')?.textContent || '').trim(), 10);
    const running = parseInt((document.getElementById('running-count')?.textContent || '').trim(), 10);
    const jobVisible = ['build-job', 'initialization-job'].some((id) => {
      const n = document.getElementById(id);
      return n && !n.hidden;
    });
    const debianOk = Boolean(lastData) && !pollError;
    group.hidden = debianOk && Number.isFinite(total) && total === 0 && !jobVisible;
    if (navLabel) navLabel.hidden = group.hidden;
    if (nav) nav.hidden = group.hidden;
    if (!tartDecided && Number.isFinite(running)) {
      if (!tartUserChose) group.open = running > 0 || jobVisible;
      tartDecided = true;
    }
    if (jobVisible && !lastJobVisible) group.open = true;
    lastJobVisible = jobVisible;
  }

  function showTartDetail() {
    const group = document.getElementById('tart-group');
    if (!group) return;
    group.hidden = false;
    group.open = true;
    tartDecided = true;
    tartUserChose = true;
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    requestAnimationFrame(() => document.getElementById('workspace-detail')?.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' }));
  }

  window.addEventListener('DOMContentLoaded', () => {
    document.getElementById('debian-new-top')?.addEventListener('click', openCreateModal);

    // A macOS VM picked in the sidebar must be visible even if its group is folded (app.js only
    // re-renders the detail panel, which lives inside the <details>).
    document.getElementById('vm-navigation')?.addEventListener('click', (ev) => {
      if (ev.target.closest('.nav-vm')) showTartDetail();
    });
    document.querySelector('#tart-group > summary')?.addEventListener('click', () => {
      tartUserChose = true;
      tartDecided = true;
    });

    // Close any open "⋯" menu on outside click or Escape.
    document.addEventListener('click', (ev) => {
      for (const d of document.querySelectorAll('.debian-menu[open]')) {
        if (!d.contains(ev.target)) d.open = false;
      }
    });
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      for (const d of document.querySelectorAll('.debian-menu[open]')) {
        d.open = false;
        d.querySelector('summary')?.focus();
      }
    });

    const watch = new MutationObserver(syncTartGroup);
    for (const id of ['vm-total', 'running-count']) {
      const n = document.getElementById(id);
      if (n) watch.observe(n, { childList: true, characterData: true, subtree: true });
    }
    for (const id of ['build-job', 'initialization-job']) {
      const n = document.getElementById(id);
      if (n) watch.observe(n, { attributes: true, attributeFilter: ['hidden'] });
    }
    // app.js fills the version after us; redraw the toolbar menu once it changes.
    const version = document.getElementById('app-version');
    if (version) new MutationObserver(() => render()).observe(version, { childList: true, characterData: true, subtree: true });

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) refresh();
    });
    window.addEventListener('gold-token-updated', () => {
      refresh(true);
    });

    render(true);
    detectHostPlatform();
    refresh(true);
    setInterval(() => {
      if (!document.hidden) refresh();
    }, POLL_MS);
  });
})();
