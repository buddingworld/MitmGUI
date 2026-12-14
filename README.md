# MitmGUI

MitmGUI 是基于 mitmproxy 内核构建的桌面抓包、调试和流量改写工具。它使用 PyQt6 提供接近 Fiddler Classic 的原生界面，同时保留 mitmproxy 对 HTTP/1、HTTP/2、WebSocket、TLS 解密和脚本扩展的成熟能力。

项目目标是让常见代理调试工作直接在图形界面中完成：抓包、查看、过滤、重放、构造请求、断点修改、自动替换、插件扩展、Host/目标分离和常用编码工具都可以在一个窗口内完成。

## 界面预览

![MitmGUI Screenshot](ScreenShot.png)

## 核心特性

### 抓包与查看

- 实时会话列表，支持排序、多选、自动滚动和颜色标记。
- 支持 HTTPS 解密，使用 mitmproxy CA 证书体系。
- 会话详情包含 Headers、Cookies、Query、WebForms、Raw、Preview、ImageView 等视图。
- Raw 视图支持搜索和编码切换，便于检查原始请求与响应内容；搜索栏的 `←` / `→` 在匹配之间前后跳转（循环），右键 `Copy To File` 会按**当前显示编码**把选中内容还原成原始字节再存盘——用 latin-1 查看二进制（如 JPG）时保存出来的文件与原始数据逐字节一致，NUL 等字符也不会丢。
- Raw / JSON / XML 视图支持右键 `Convert Selection`：URL、HTML、BASE64、BASE64 URL、Native 共 19 种转换。可编辑时直接替换选中文本，只读时弹出 `Converted Text` 窗口（带 `Copy To Clipboard`、和 Raw 相同的搜索栏、以及同样的 `Encoding` 子菜单——解码类转换会保留原始字节，切换 utf-8 / gbk / latin-1 可重新解读）；转换失败会在面板下方提示原因且不改动文本。
- 支持会话保存、加载、清空和 URL 批量复制。

### 请求操作

- Replay：一键重放选中请求。
- New Session：从 Raw HTTP 请求快速构造新会话并发送。
- Edit：在 GUI 中编辑请求字段、请求头和请求体。
- SendTo：将请求转发到配置好的外部代理或调试工具。
- New Session 支持请求目标和 `Host` 头分离，例如连接到 `https://domain:8888/` 时仍可保留 `Host: domain:888`。

### 规则与拦截

- Filter Rules：按 URL、Host、方法、状态码等条件过滤会话。
- Breakpoint Rules：按规则拦截请求或响应，修改后再放行。
- Auto Rules：自动执行颜色标记、响应替换、请求/响应内容替换。
- Auto Rules 的匹配位置（Item）中 `Request.Url` 是完整 URL（`https://host/path?query`），另有 `Request.Url.Path`（`/path`）和 `Request.Url.QueryString`（`query`）两个条目；Replace 的目标（In）里原来的 `URL` 已统一为 `Request.Url`，旧规则里的 `URL` 仍可正常读取。
- Auto Rules 匹配 `Request.Header` / `Response.Header` 时，文本按 `name: value` 逐行给出（如 `Host: a.com`），与 Replace 在 Headers 上的匹配格式一致，可直接写整行。
- Auto Rules 的 `Add` 动作在指定 `Request.Headers` / `Response.Headers` 中不存在该 `Key` 时补上 `Key: Value`，已存在时不覆盖。
- Auto Rules 的 Item 与 Replace 的 In 新增 `Request.SNI`：匹配时取客户端 ClientHello 中的 SNI；Replace 时对这段 SNI 文本执行 Source → Destination，并把结果作为上游 TLS 握手使用的 SNI。纯 HTTP、New Session 重放等没有 SNI 的请求不匹配也不替换。已有连接如果使用其它 SNI 不会被复用，会新建连接。和 URL 改写一样，建议保持 `Lazy connections` 开启（默认），让规则在建立上游连接之前运行。
- 编辑 GET 形式的请求包时不再自动加入 `Content-Length: 0`；用户自己写的 `Content-Length` 仍会被保留。
- 右键 Copy - Session 仅在多个数据包之间插入 `======` 分割线，不再在末尾追加空行和分割线。
- Ctrl+F 查找会话：`确认搜索` 两侧的 `←` / `→` 在匹配结果之间跳转（循环），搜索窗口不再自动关闭；在 `确认搜索` 上右键选择 `搜索并选中` 可一次性选中所有匹配会话。
- URL Replace 只改写连接目标（mitmproxy 按 `request.host` / `request.port` 选择上游服务器），**不改动 `Host` 头**；需要连 `Host` 一起改时，再加一条针对 `Request.Headers` 的规则即可（如 `Host: a.com` → `Host: b.com`）。
- Config - Connections 里有 `Lazy connections` 开关（默认开启）：上游连接推迟到规则跑完之后才建立，因此连接目标由规则决定，不受原目标是否可达/能否解析影响。关掉则恢复 mitmproxy 的 eager 策略（会精确镜像服务端 ALPN，但规则只能重定向可达的目标）。
- Config - Connections 中 `Listen IP` 与端口在同一行显示，`Http Versions` 的三个选项也在同一行显示。
- Config - Connections 新增 `Other Protocol Listener`：可单独启用一个 SOCKS5 / VLESS / VMess / Trojan 监听地址（独立的 IP、端口，以及 VLESS/VMess 的 UUID 或 Trojan 密码；SOCKS5/VLESS/VMess/Trojan 均为明文 TCP 传输，不在此处终止 TLS/WebSocket 包装）。下方会按当前协议和地址生成可复制的分享链接（VLESS 为 `vless://...?security=none&type=tcp`），Listen IP 为 `0.0.0.0` 时链接自动使用本机局域网 IP。监听器收到的 HTTP/HTTPS 流量会像普通代理连接一样被 mitmproxy 解析、解密并出现在会话列表中；无法解析的原始 TCP 流量则显示在 Tools - Socket 中。
- Hosts Remapping 支持连接目标重映射，并可保留原始 Host 头。它是在建连时改写地址（`server_connect` 钩子），所以 **eager / lazy 两种策略下都生效**，与上面的 `Lazy connections` 开关无关。

```text
domain:888 domain:8888
```

上面的规则表示浏览器访问 `domain:8888` 时，代理实际连接 `domain:888`，但请求头中的 `Host: domain:8888` 保持不变。

### 插件系统

- Plugins 窗口支持加载、启用、禁用、卸载和排序 Python 插件。
- 插件支持 mitmproxy 风格 hook，例如 `request`、`response`、`websocket_message`。
- 插件 API 可访问会话列表、写入 Logs、打开 New Session。
- 内置插件日志会进入 Logs 窗口的 Plugin 分类，便于排查插件行为。
- 插件可自定义配置：在插件里写 `config_schema()` 声明参数（数字、单行/多行字符串、勾选框、下拉框、单选、多选），Plugins 窗口里右键插件选 `Config` 即可打开配置窗口。配置保存在插件同级的 `data/<插件名>/config.json`，保存后插件会自动重新加载；插件内用 `load_config()`（或 `api.load_config()`）读取。示例见 `plugins/Plugin_DemoConfig.py`。

### Tools 工具箱

Tools 窗口提供常用调试工具：

- DNS：支持 UDP、TCP、DoH 查询，内置常用 DNS 服务器，查询异步执行，不阻塞窗口。
- Native2String：支持 Unicode escape 与普通字符串互转。
- Base64：支持 padding、逐行编码、严格解码和逐行解码。
- URL：支持普通编码、完整字节编码、逐行处理，解码时兼容 `+` 转空格。
- 窗口右上角有 `Always on Top` 勾选框（默认关闭），可让 Tools 窗口始终置顶。
- WebSocket 会话窗口：消息按聊天气泡展示，气泡宽度上限 936px（比原来宽 80%），窗口默认 1100px 宽；超长内容折叠为 3 行并可展开；无法在词边界换行的长串（紧凑 JSON、base64、token）也会自动换行完整显示，单行消息不会再被截断。
- Socket 会话窗口（Tools - Socket）：按与 WebSocket 窗口相同的聊天形式展示原始 TCP 会话，支持双击查看消息、向两个方向注入数据、断开连接和从列表移除。

### 配置与运行体验

- Config 窗口集中管理 HTTPS、连接、系统代理、SendTo 和通用设置。
- 会话列表字号只由 Config 中的 `Session List Font Size` 决定，不再受主题样式表字号影响（此前打开再关闭 Config 会让字号跳变）。
- 支持系统代理一键切换，默认监听 `127.0.0.1:8080`。
- 锁屏（`Win+L`）后通过 Windows 远程桌面解锁时，会重新应用无边框 DWM 阴影并强制重绘窗口，避免窗口内容变成透明、按钮仍可点击的状态。
- Logs 窗口按 Plugin、Info、Error、Debug 分类展示运行日志。
- `rules.py` 自定义脚本可热加载，适合实现一次性或高度定制的流量处理逻辑。
- 配置文件损坏或缺失时自动回退默认值，避免 GUI 无法启动。

## 安装与启动

运行环境：

- Python 3.12+
- Windows、macOS 或 Linux 桌面环境

安装依赖并启动：

```bash
pip install -r requirements.txt
python -m mitmproxy.tools.main mitmgui
```

开发模式安装后也可以直接运行：

```bash
pip install -e .
mitmgui
```

启动后点击工具栏的 Config，可以开启系统代理或调整监听地址、端口、HTTPS 解密等设置。

## 常用文件

这些文件位于程序运行目录，通常是启动 MitmGUI 时的当前工作目录。

| 文件 | 用途 |
| --- | --- |
| `Config.json` | GUI 设置、监听地址、HTTPS、系统代理、SendTo 配置 |
| `filter.json` | Filter Rules 规则 |
| `autos.json` | Auto Rules 规则 |
| `hosts.txt` | Hosts Remapping 规则，支持目标 host/port 映射 |
| `plugins.json` | 插件列表、启用状态和顺序 |
| `rules.py` | 自定义 Python 规则脚本 |
| `certs/` | mitmproxy CA 证书目录 |

## 快捷键

| 快捷键 | 功能 |
| --- | --- |
| `R` | 重放选中请求 |
| `E` | 打开 New Session |
| `F2` | 切换编辑模式 |
| `F11` | 切换断点拦截 |
| `Shift+F11` | 编辑断点规则 |
| `F12` | 切换系统代理 |
| `Ctrl+F` | 查找会话 |
| `Ctrl+U` | 复制选中请求 URL |
| `Ctrl+R` | 编辑 `rules.py` |
| `Ctrl+E` | 切换自动滚动 |
| `Ctrl+X` | 清空会话列表 |
| `Ctrl+0` | 清除选中会话颜色 |
| `Ctrl+1` - `Ctrl+9` | 为选中会话设置颜色 |

## 插件示例

插件是普通 Python 文件，可以放在任意位置后通过 Plugins 窗口加载。一个最小插件示例：

```python
def info():
    return {"description": "Log every request URL"}


def request(flow, api):
    api.logs.info(flow.request.pretty_url)
```

更多示例可参考 `plugins/` 目录。

## 致谢

MitmGUI 的代理核心、协议解析和证书体系基于开源项目 [mitmproxy](https://github.com/mitmproxy/mitmproxy)。
