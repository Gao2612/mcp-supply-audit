# mcp-supply-audit

[English](README.md) | **简体中文**

在安装一个 npm / PyPI 包或 MCP server **之前**，先看看它里面有什么。

装一个包，就是让别人的代码用你的权限运行。AI 客户端又把这件事变成了随手一行：`npx -y some-mcp-server`。`mcp-supply-audit` 会把包下载下来，在内存里解开，读它的代码，然后告诉你哪几行像投毒、为什么。它从不安装，也从不执行包里的任何东西。

```bash
npx github:Gao2612/mcp-supply-audit npm:some-mcp-server
```

## 查什么

每条结果都给出文件、行、列，查到了什么、为什么可疑，以及什么情况下它其实没问题。

| 规则 | 查什么 | 最高级别 |
| --- | --- | --- |
| **SA-001** 安装期执行 | `preinstall` / `install` / `postinstall` 脚本（包括捆绑在里面的包）、`setup.py`、`setup.cfg`、构建脚本和包内自带的构建后端、`binding.gyp` 里的命令、`.pth` 文件，看它们有没有下载东西再运行。会顺着脚本查到它用到的其他脚本和文件。任何代码把下载的东西存成 git 钩子也算，因为 git 会自己运行它 | critical |
| **SA-002** 混淆载荷 | base64、hex 或压缩文本解码后执行；从网络拿代码来执行，包括从标准输入喂给 shell 或解释器；把藏起来的程序存成文件再启动；把代码推到编辑器看不见的右边；用不可见字符藏数据；用形近字母或特殊编码藏 Python 代码；只用标点符号写成的程序；混淆工具处理过的代码；把函数名编码后再调用 | critical |
| **SA-003** 密钥外发 | 整个环境变量、SSH 和云密钥、npm / PyPI token、浏览器数据、钱包，或者向 `gh`、`gcloud`、云主机要来的登录凭证，经请求、socket、DNS 查询、聊天机器人或 `curl` 发出去；偷换你复制的钱包地址 | critical |
| **SA-004** 自传播 | 复制自己、改写别的已安装的包、发布包 | notice（只提示） |
| **SA-005** 可疑网络 | 裸 IP、随机生成的域名、匿名收数据的服务、非官方 registry、直接从网址装的依赖、远程 shell | 远程 shell 为 critical，不安全的依赖地址为 high，其余基本只提示 |
| **SA-006** 元数据异味 | 和知名包只差一个字母的名字、装的其实是另一个包的依赖别名、第一次出现的发布者、版本号跳变、以前的版本没有而这一版新增的安装脚本、突然丢失的构建签名、压缩包里同一个名字下有两份不同的文件 | high |
| **SA-007** 假冒的智能体技能 | 智能体技能（`SKILL.md`、`skill.json` 或技能元数据）的名字模仿知名技能，或者安装量和上线时间对不上。安装量用的是包自己写的数字，不会去查下载量。安装脚本单独出现只作提示，和前两样同时出现、或者自己去联网取代码时才扣分 | high；安装时联网取代码是 critical |

代码规则跟踪的是数据流向，不是关键字。把 `process.env` 交给子进程没问题，把它放进请求体就有问题。把一个 API key 发给一个服务，是所有客户端的正常工作方式，所以不报。JavaScript / TypeScript 用 TypeScript 编译器解析，Python 用它自带的 `ast` 模块解析。

### 评分

满分 100。每条规则只按它最严重的一次扣一回分：critical 扣 80，high 扣 45，medium 扣 15。**notice 永远不扣分**：正常的部署、备份代码也会复制自己、也会连奇怪的地址，所以这些只当提示，不当结论。

如果包里有读不了的代码（比如编译好的二进制），就**不给评分**，因为这时给高分等于替没人看过的部分作保。你用别的办法确认过那些文件后，可以加 `--accept-unread`。

压缩包按 npm 和 pip 实际的解包方式来读。同一个名字下有两份不同的文件，或者几个名字在 macOS 和 Windows 上会变成同一个文件时，每一份都会查。只有部分工具才会解出来的内容也会读，读不了的会列出来。

包里夹带的压缩包也会打开，最多往里开三层，不看文件名只看内容：zip（包括 `.whl`、`.jar`、`.pyz`）、tar、gzip、Brotli、bzip2、xz、Zstandard（需要 Node 22.15 以上），以及 Electron 的 `.asar`。里面的代码和其他代码一样查；`.asar` 放在自己旁边的文件会从旁边读，包里没带那份拷贝时列为没读到。7z、RAR、加密的、损坏的和解开后过大的，会列为没读到。

结果干净，只说明没发现这些特征，不能证明这个包安全。

## 用法

```bash
mcp-supply-audit npm:chalk                       # npm 上的最新版
mcp-supply-audit npm:chalk@5.3.0                 # 指定版本
mcp-supply-audit pypi:requests==2.32.3           # PyPI：读一个 wheel 和源码包
mcp-supply-audit ./cloned-mcp-server             # 本地目录
mcp-supply-audit ./package-1.0.0.tgz             # 已经下载好的包

mcp-supply-audit npm:some-server --format json --output report.json
mcp-supply-audit npm:some-server --fail-on high  # 达到这个级别时退出码为 1
mcp-supply-audit . --exclude test/fixtures       # 跳过某个路径，报告里会写明
```

想留着常用，可以装一次：

```bash
npm install -g github:Gao2612/mcp-supply-audit
```

更新时先运行 `npm rm -g mcp-supply-audit`，再重新安装。npm 12 默认不从 Git 安装，要加上 `--allow-git=root`。

不写前缀时按 npm 查，可以用 `--ecosystem pypi` 改。需要 Node.js 20 或更新版本；读 Python 代码还需要 Python 3.8 或更新版本。在代理后面使用时，Node.js 22.21 或更新版本设置 `NODE_USE_ENV_PROXY=1` 后会走代理。

多数包几秒就能扫完。只要机器的核心和内存够用，会同时分析最多四个文件。如果包里有好几个几 MB 大的打包文件，仍可能要一分钟左右。

### GitHub Action

```yaml
- uses: Gao2612/mcp-supply-audit@main
  with:
    target: "npm:some-mcp-server@1.4.2"
    fail-on: "high"
```

目前还没有正式版本，所以示例跟的是 `main`。真要用在流水线里，请固定到某个 commit。

## 和另外两个仓库的分工

| 时机 | 工具 | 回答的问题 |
| --- | --- | --- |
| 安装之前 | **mcp-supply-audit** | 这个包是不是冲着害我来的？ |
| 自己的代码 | [mcp-desktop-guard](https://github.com/Gao2612/mcp-desktop-guard) | 这个 Electron 应用或 MCP server 有没有别人能利用的漏洞？ |
| 文档进来时 | [local-ai-ingestion-bench](https://github.com/Gao2612/local-ai-ingestion-bench) | 这条处理流程扛不扛得住恶意文档？ |

## 它不做什么

- **不是杀毒软件。** 没有特征库，也没有沙箱。查已知病毒请用 ClamAV 或 VirusTotal。
- **不读依赖。** 报告会写明有几个直接依赖，不认识的请逐个查。
- **跨文件只跟踪几步。** 密钥或载荷经过一长串文件才发出去或运行，有可能漏掉；用少见的写法把命令拆开，再交给别的函数去运行，也可能漏掉。
- **对特别大的文件查得松一些。** 很多库打包成一个文件时，两处可疑的地方可能毫无关系，所以离得近才算数。
- **不认识所有容器格式。** 包里的 Linux 安装包和磁盘镜像不会打开，也不会列出来。
- **不读编译好的代码**，遇到时会说明，并且不给评分。
- **用心的攻击者能绕过任何静态检查。** 它能抬高成本，抓住常见的手法。

## 在真实的包上试过

2026 年 12 月 31 日，用这些规则扫了 635 个常用包（npm 403 个，PyPI 232 个），约 24 万个代码文件。609 个没有扣分。另外 26 个：

| 包 | 得分 | 原因 |
| --- | --- | --- |
| `dotenv-expand` | 85 | 版本号确实从 13.0.0 跳到了 1000.0.0 |
| `@wonderwhy-er/desktop-commander` | 85 | `postinstall` 脚本会启动程序，并发送安装统计 |
| `gradio` | 85 | 分享应用时会下载一个隧道程序并运行 |
| `locust` | 85 | 你给它一个网址时，会从那里下载测试脚本并加载 |
| `serena-agent` | 85 | 下载语言服务器并启动它们 |
| `@pulumi/pulumi` | 85 | 你要它装命令行工具时，会下载官方安装脚本并运行 |
| `pm2` | 85 | 能从网址安装模块，并启动它 |
| `pre-commit` | 85 | 遇到用 Rust 写的钩子时，会下载 Rust 的官方安装程序并运行 |
| `ansible-core` | 85 | 它的 `apt` 模块会从你给的网址下载 `.deb` 并安装 |
| `firebase-tools` | 85 | 会下载一个构建工具并运行 |
| `litellm` | 85 | **误报**：启动编程助手时，会交给它一份设置文件，里面是下载来的模型列表 |
| `psutil` | 85 | 源码包里的一个开发脚本会下载 `get-pip.py` 并运行 |
| `nuitka` | 55 | 会下载工具链并运行；`setup.py` 引用了这段代码，所以按安装时运行来算 |
| `browser-use`、`open-interpreter` | 55 | 会运行收到的代码：本机 REPL 进程发来的，以及从网址加载的配置 |
| `babylonjs`、`maplibre-gl`、`monaco-editor`、`p5`、`streamlit` | 55 | 里面给浏览器用的代码会下载脚本并执行 |
| `pkg` | 55 | 它本来就是用来打包程序、再解开运行的 |
| `kivy` | 20 | 报错工具在问过你之后，会把你的环境变量发到公开的 GitHub gist |
| `pyodide` | 55 | 在浏览器里运行 Python，会执行从下载的 WebAssembly 模块里取出的文本 |
| `sphinx` | 55 | **误报**：源码包里的一个测试会通过 HTTP 读取自带的测试数据并执行 |
| `pdm`、`poetry` | 55 | 测试文件里有旧版 setuptools 的 whl，其中的 `easy_install` 会下载别的包并运行它的 `setup.py` |

除了 `sphinx` 和 `litellm`，其他几个确实做了报告里说的事，但并无恶意。`sphinx` 是有意保留的：相对地址看着无害，但一个 `<base>` 元素或包里的另一个文件就能把它指到别处。规则是边扫其中很多包边调的，所以换一批包误报会更多：在 225 个之前没用过的包上，第一次跑出 6 个误报，其中 3 个是 critical，现在修好了 5 个。另外，635 个里有 92 个含有编译好的或读不了的文件（有些在测试用的压缩包里），不加 `--accept-unread` 时不给评分。

规则还没有在真实的恶意包上测过。恶意的一侧靠样本，以及按公开分析文章重写的 11 起真实事件的测试，从 `eslint-scope`（2018）到 Shai-Hulud（2025）和 LiteLLM（2026）。此外，[`tests/shapes/`](tests/shapes) 把常见的攻击写成了 825 种写法，旁边配了 285 个不该扣分的日常程序。这些都是只读不运行的无害文本。

## 开发

```bash
git clone https://github.com/Gao2612/mcp-supply-audit.git
cd mcp-supply-audit
npm ci
npm test            # 单元测试，包含全部样本
npm run self-test   # 只跑样本，每个一行
```

[`samples/`](samples/README.md) 里有 17 个该报的包和 9 个不该报的包，全部无害。

## 负责任地使用

查到东西，是去读那段代码的理由，不是对方有恶意的证据。公开说某个包有问题之前，请先人工核对；确认是恶意包，请报告给 [npm](https://docs.npmjs.com/reporting-malware-in-an-npm-package) 或 [PyPI](https://pypi.org/security/)。

## 开源协议

[MIT](LICENSE)
