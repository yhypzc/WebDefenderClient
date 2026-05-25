# WebDefenderClient
<<<<<<< HEAD

WebDefenderClient 是一个面向移动/嵌入式 Linux 环境的 URL 防护客户端。程序通过 `tcpdump` 抓取 TCP 流量，解析 HTTP Host/URL 与 HTTPS SNI，将发现的 URL 提交到 WebDefender 服务端检测，并根据检测结果维护本地缓存与 hosts 拦截策略。

## 功能概览

- 实时抓取 TCP 流量并解析 HTTP 请求、HTTP 响应和 TLS ClientHello SNI。
- 调用远端 URL 检测接口，默认接口为 `/api/url/check`。
- 使用本地 SQLite 缓存 URL 检测结果和域名策略。
- 将阻断域名同步到 hosts 文件，实现本机访问拦截。
- 启动 Watchdog 子进程，主进程异常退出时自动恢复 hosts。
- 提供 hosts 恢复和缓存数据库清理工具。

## 模块关系

WebDefenderClient 以 `main.cpp` 为启动编排入口，各模块围绕“抓包解析 -> URL 检测 -> 策略落库 -> hosts 拦截”这条链路协作。

```text
main.cpp
├── Config
│   └── 读取 config/config.ini，提供 tcpdump、服务端、数据库和 hosts 配置
├── CacheDatabaseManager
│   ├── 保存 URL 检测缓存
│   ├── 保存域名阻断策略
│   └── 向 HostsManager 通知策略变化
├── HostsManager
│   ├── 维护 hosts 基础内容
│   └── 将数据库中的阻断域名同步到 hosts
├── UrlCheckResultQueue
│   └── 在 UrlCheckClient 和 UrlPolicyManager 之间传递检测结果
├── UrlCheckClient
│   ├── 接收 PcapParser 提取到的 URL
│   ├── 查询本地缓存
│   └── 调用远端 /api/url/check 并写入结果队列
├── UrlPolicyManager
│   ├── 消费检测结果队列
│   ├── 根据 verdict/confidence/block_warn 生成域名策略
│   └── 写入 CacheDatabaseManager
├── PcapCaptureAnalyzer
│   ├── 启动 tcpdump
│   ├── 解析 pcap 数据流
│   ├── 从 HTTP 请求中提取完整 URL
│   └── 从 TLS ClientHello 中提取 SNI 并生成 https URL
└── WebDefenderWatchdog
    └── 主进程异常退出时恢复 hosts
```

辅助模块：

- `UrlUtils`：负责 URL 和域名规范化，供检测、缓存和策略模块复用。
- `UrlCheckResult`：定义检测结果结构、JSON 解析和线程安全结果队列。
- `Logger`：统一输出运行日志。
- `tools/RestoreHosts`：手动恢复 hosts。
- `tools/ClearCacheDatabase`：手动清理缓存数据库。

## 程序运行机制

程序启动后首先加载配置并初始化数据库。数据库初始化完成后，会把配置中的 `default_block_domains` 写入域名策略表，并把服务端地址加入自身白名单，避免客户端把访问检测服务的流量再次提交检测。

随后主程序创建 `HostsManager` 和 `WebDefenderWatchdog`。`HostsManager` 会先恢复基础 hosts，再从数据库读取当前被阻断的域名列表并写入 hosts。数据库中的策略一旦变化，会通过回调触发 hosts 再同步。

流量检测由 `PcapCaptureAnalyzer` 驱动。它会 fork 出 `tcpdump` 子进程，并使用如下参数输出 pcap 数据流：

```bash
tcpdump -i any -s 0 -U -w - tcp
```

主进程内部使用三个工作线程处理抓包数据：

```text
capture_loop  ->  parse_loop  ->  analyze_loop
读取 tcpdump      拆分 pcap 包     解析 TCP/HTTP/TLS 并提取 URL
```

`analyze_loop` 会忽略指向检测服务端自身的连接。对于明文 HTTP，它解析请求行和 `Host` 头，组合成 `http://host/path`。对于 HTTPS，它解析 TLS ClientHello 的 SNI，组合成 `https://domain/`。同一个运行周期内重复发现的 URL 会被去重。

提取出的 URL 会提交给 `UrlCheckClient`。该模块先检查本地缓存和域名策略，缓存未命中时向服务端接口发起检测请求。检测结果写入 `UrlCheckResultQueue`，再由 `UrlPolicyManager` 消费。

`UrlPolicyManager` 根据检测结果更新本地策略：

- `block` 结果会写入阻断策略。
- 当 `block_warn` 为 `true` 时，`warn` 结果也可转为阻断策略。
- 安全或过期结果会保持缓存，用于减少重复请求。

策略写入数据库后，`CacheDatabaseManager` 触发策略变更回调，`HostsManager` 重新生成 hosts 内容。这样后续系统访问相同恶意域名时，会被本机 hosts 解析阻断。

程序收到 `SIGINT` 或 `SIGTERM` 时会进入正常退出流程：停止抓包解析、停止 URL 检测线程、停止策略管理线程、关闭数据库维护线程、恢复基础 hosts，并通知 Watchdog 这是正常退出。若主进程异常终止，Watchdog 没有收到正常退出标记，会尝试恢复 hosts，避免设备长期保留异常阻断配置。

## 目录结构

```text
.
├── CMakeLists.txt
├── main.cpp
├── PcapParser.*                # tcpdump pcap 流解析与 URL/SNI 提取
├── UrlCheckClient.*            # URL 检测 API 客户端
├── UrlCheckResult.*            # 检测结果解析与队列
├── UrlPolicyManager.*          # 检测结果到阻断策略的转换
├── CacheDatabaseManager.*      # SQLite 缓存和策略数据库
├── HostsManager.*              # hosts 文件维护
├── Config.*                    # JSON 配置读取
├── Logger.*                    # 日志输出
├── UrlUtils.*                  # URL/域名处理工具
├── config/
│   └── config.ini
├── tcpdump/
│   └── tcpdump
└── tools/
    ├── RestoreHosts.cpp
    ├── ClearCacheDatabase.cpp
    └── WebDefenderWatchdog.cpp
```

## 构建要求

- CMake 4.2 或更高版本。
- 支持 C++26 的 C++ 编译器。
- POSIX/Linux 运行环境，源码使用了 `fork`、`pipe`、`poll`、`unistd`、`waitpid` 等接口。
- SQLite3 开发库。代码直接使用 `sqlite3`，构建环境需要能找到对应头文件和库。
- 可执行的 `tcpdump`，默认放在 `tcpdump/tcpdump`。
- 运行时需要足够权限执行抓包和修改 hosts；在 Android/类 Android 环境通常需要 root。

> 注意：当前 `CMakeLists.txt` 仅显式链接了 `dl`。如果你的工具链没有自动链接 SQLite3，可能需要在 CMake 中补充 `sqlite3` 链接项。

## 构建

在项目根目录执行：

```bash
cmake -S . -B cmake-build-debug-ndk
cmake --build cmake-build-debug-ndk
```

构建会生成 4 个可执行目标：

- `WebDefenderClient`：主客户端。
- `RestoreHosts`：恢复 hosts 文件。
- `ClearCacheDatabase`：删除本地缓存数据库。
- `WebDefenderWatchdog`：主程序自动拉起的 hosts 恢复守护进程。

`POST_BUILD` 步骤会将运行所需文件复制到：

```text
cmake-build-debug-ndk/release/
├── WebDefenderClient
├── tcpdump/
│   └── tcpdump
├── config/
│   └── config.ini
├── database/
└── tools/
    ├── RestoreHosts
    ├── ClearCacheDatabase
    └── WebDefenderWatchdog
```

## 配置

运行配置位于 `config/config.ini`，内容为 JSON 对象：

```json
{
  "tcpdump_path": "./tcpdump/tcpdump",
  "host": "192.168.43.220",
  "port": 5000,
  "api_path": "/api/url/check",
  "database_path": "./database/url_database.db",
  "cache_retention_days": 30,
  "block_warn": false,
  "hosts_path": "/system/etc/hosts",
  "default_block_domains": []
}
```

主要字段：

- `tcpdump_path`：tcpdump 可执行文件路径。
- `host` / `port` / `api_path`：URL 检测服务地址。
- `database_path`：本地 SQLite 缓存数据库路径。
- `cache_retention_days`：缓存保留天数。
- `block_warn`：是否拦截 warn 级别结果。
- `hosts_path`：需要维护的 hosts 文件路径。
- `default_block_domains`：启动时写入本地策略库的默认阻断域名。

## 运行

进入 release 目录后运行主程序：

```bash
cd cmake-build-debug-ndk/release
chmod +x WebDefenderClient tools/* tcpdump/tcpdump
./WebDefenderClient
```

程序启动后会：

1. 读取 `./config/config.ini`。
2. 初始化 `./database/url_database.db`。
3. 启动 Watchdog。
4. 恢复并同步 hosts 阻断规则。
5. 启动 tcpdump 抓包。
6. 解析流量中的 URL/SNI 并提交到服务端检测。

按 `Ctrl+C` 可正常停止。正常停止时会停止后台线程、恢复基础 hosts 内容并退出。

## 工具

恢复 hosts：

```bash
cd cmake-build-debug-ndk/release
./tools/RestoreHosts
```

也可以指定 hosts 路径：

```bash
./tools/RestoreHosts /system/etc/hosts
```

清理缓存数据库：

```bash
cd cmake-build-debug-ndk/release/tools
./ClearCacheDatabase
```

该工具默认读取 `../config/config.ini` 中的 `database_path`，删除前需要输入大写 `Y` 确认。

`WebDefenderWatchdog` 不需要手动运行。它由主程序自动启动，用于在主程序异常退出时恢复 hosts。

## 服务端接口

客户端会向配置中的 URL 检测接口提交待检测 URL。默认地址：

```text
http://192.168.43.220:5000/api/url/check
```

请确保服务端可从客户端所在设备访问，并避免将服务端自身流量重复提交；客户端会跳过指向配置中 `host:port` 的连接。

## 注意事项

- 修改 hosts 和抓包通常需要 root 权限。
- `hosts_path` 默认是 `/system/etc/hosts`，在普通 Linux 上可改为 `/etc/hosts` 或测试用临时文件。
- 当前项目更适合在 Linux/Android NDK 风格环境构建运行，不适合 Windows 原生直接运行。
- 如果 release 目录中缺少 `tcpdump/tcpdump`，主程序无法开始抓包。
=======
Initial version
>>>>>>> 398f3d22d5698a1c3f97385519767df3df23779a
