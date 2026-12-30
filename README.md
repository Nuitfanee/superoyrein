# SuperOyrein · 超级由刃

网页驱动：[oyrein.click](https://oyrein.click/)

SuperOyrein 基于 [SuperLamzu](https://github.com/Nuitfanee/SuperLamzu)，为破荒·零（PONG ZERO）提供 **Windows 烧录器、SUPER 固件补丁构建器与命令行配置工具**。

## 下载

Windows x64 单文件烧录器 · [v0.4.1 发布说明与 SHA-256](https://github.com/Nuitfanee/superoyrein/releases/tag/v0.4.1)

- [SuperOyrein-PONG_ZERO-0.4.1-00.00.04.11-windows-x64.exe](https://github.com/Nuitfanee/superoyrein/releases/download/v0.4.1/SuperOyrein-PONG_ZERO-0.4.1-00.00.04.11-windows-x64.exe)
- [SuperOyrein-PONG_ZERO-0.4.1-00.00.04.00-windows-x64.exe](https://github.com/Nuitfanee/superoyrein/releases/download/v0.4.1/SuperOyrein-PONG_ZERO-0.4.1-00.00.04.00-windows-x64.exe)

## 支持设备

| 鼠标 | 配套接收器 | 原厂构建基底 |
| --- | --- | --- |
| 破荒·零（PONG ZERO / DM196，nRF54H20、PAW3950），USB `373E:0085` | PONG ZERO 8K Dongle（H20），USB `373E:0086` | `00.00.04.11` 或 `00.00.04.00` |

两套固件的 SUPER 版本均为 `v0.4.1`。每套的鼠标和接收器采用相同原厂基底，包含对应的原厂恢复镜像。安装和恢复只处理鼠标 APP 和接收器 CPURAD APP，保留接收器的原厂 CPUAPP。

两版沿用各自的原厂无线运动格式：`.04.00` 的运动包每包一笔；`.04.11` 在 1K、2K、4K 每包最多两笔，由接收器按顺序分别向电脑上报，8K 每包一笔。`.04.11` 配套另修复了 USB 暂停期间无线重连并协商新回报率后，恢复时可能沿用旧回报率并使移动报告积压的问题。修复已通过离线 Thumb 回放，实机仍待验证。

## 当前功能

| 功能 | 使用范围 |
| --- | --- |
| 高级消抖 | 三个鼠标档案各自配置前消抖、后消抖、按下锁定和释放锁定。 |
| 传感器帧率（FPS） | 支持原厂、固定和动态时序。 |
| PAW3950 调校 | 可独立调整落地平滑、高 DPI 平滑、静止死区和慢速 DPI 降档抑制。 |
| 多档抬升距离（LOD） | 保留原厂 0.7、1、2 mm，新增如 1.5 mm 的估算档；支持有线与配套接收器转发设置，随鼠标档案保存。实际距离需用所选鼠标垫测量。 |
| 五频跳频 | 自定义接收器的五个无线频点，由接收器保存并在下次连接时启用。 |
| 高级设置保存 | 可显式保存 FPS 和传感器配方，并用命令行备份、恢复高级记录。 |
| 固件时钟 | 鼠标与接收器 CPURAD 在启动时请求 320 MHz 全局时钟。 |
| [无线快传](#无线快传) | 鼠标无线更新；Windows 烧录器随后通过 USB 更新接收器。 |

原厂的 CPI 档位、MotionSync、配对、按键与宏继续沿用原厂配置。

## 网页驱动

用桌面版 Chrome 或 Edge 打开 [oyrein.click](https://oyrein.click/)，点击「连接设备」，选择 USB 直连的鼠标，或连接已与鼠标配对的 8K 接收器。识别到 SUPER 固件后，进入设备的「SUPER」页调整高级参数。应用帧率或传感器配方后，可用「持久化保存」让鼠标在重启后加载这些设置。

## 安装与恢复原厂

[Windows 烧录器](#下载)内置 SUPER 和原厂恢复镜像，需要 Windows 10/11 x64 和 Microsoft Edge WebView2 Runtime。按目标原厂基底选择 EXE。首次安装或恢复原厂时，同时通过 USB 连接鼠标与配套接收器，再选择「安装 SUPER」或「恢复原厂」。有线流程先处理接收器，再处理鼠标。

刷写前请阅读[风险与责任](#风险与责任)。自行从源码构建时，按[构建指南](docs/build.md)准备原厂输入并离线验证。

## 无线快传

已安装兼容 SUPER 的 PONG ZERO 可使用无线快传（OTA）。只把配套 8K 接收器接到 USB，拔下鼠标线，唤醒已配对且电量充足的鼠标。烧录器会读取设备的快传能力；能力满足时，支持在两种原厂基底之间双向切换，也支持重刷同一版本。首次安装、恢复原厂、预检未通过或快传未完成时，按烧录器指引使用[有线流程](#安装与恢复原厂)。

Windows 烧录器通过预检后先无线更新鼠标，等鼠标重连并通过版本、APP 长度和 CRC32 校验，再经 USB 更新接收器 CPURAD。下方命令行流程只更新鼠标 APP。更换原厂基底时，建议使用 Windows 烧录器完成双端更新。

先用 `list` 找到 PID 为 `0086` 的接收器序列号。`plan` 离线复核本地构建的配套镜像，输出待写入 APP 的长度、CRC32 和 SHA-256；`status` 查询所选设备的快传状态，接收器空闲时也会显示双端 SUPER 版本。以下命令使用默认 `.04.11` 目标；选择 `.04.00` 时，在 `plan` 和 `update` 命令中加 `--factory-version 00.00.04.00`。

```powershell
python -m superlamzu ota list
python -m superlamzu ota plan --model PONG_ZERO
$serial = '<配套接收器序列号>'
python -m superlamzu ota status --model PONG_ZERO --receiver-serial $serial
```

确认预检结果并准备好有线恢复材料后，选一个尚不存在的任务目录，再执行会写入鼠标固件的命令：

```powershell
$job = '.\backups\pong-zero-ota-01'
python -m superlamzu ota update --model PONG_ZERO --receiver-serial $serial --job $job
```

工具会核对设备和快传能力，将新 APP 分段传入鼠标的暂存区，完整性校验通过后才提交安装。收到安装确认后，还要等鼠标重连并核对运行 APP 的长度和 CRC32，才算完成。

如果中断或超时，保留任务目录，等鼠标恢复普通无线连接后先用 `status` 查询。若已提交安装，可用 `python -m superlamzu ota verify --job $job` 复查运行镜像，无需再次刷写。缺少安装应答时，即使读回镜像吻合，也无法确认本次升级成功。任务目录中的 `app-expected.bin` 是待安装镜像，`flash-state.json` 是过程记录；刷写前的原始数据需另行备份。

## 命令行配置与离线构建

安装 Python 依赖后，可在项目根目录读取鼠标能力、查询当前 LOD 档案值或查看接收器跳频状态：

```powershell
python -m pip install -r requirements.txt
python -m superlamzu cfg --mouse pong-zero caps
python -m superlamzu cfg --mouse pong-zero get lod-raw
python -m superlamzu cfg --via receiver hop-table --receiver pong-zero
```

按[构建指南](docs/build.md)准备所选版本的两份原厂 APP，即可在本地离线生成并复核配套镜像。

## 来源与许可

项目拥有权利的代码采用 [MIT 许可证](LICENSE)，来源及适用范围见 [NOTICE.md](NOTICE.md)。

## 法律与免责声明 / Legal & Liability Disclaimer

### 1. 非官方声明与商标指示性使用 / Non-Affiliation & Nominative Trademark Use

**SuperOyrein 是独立第三方开源项目，与 Oyrein（由刃）、PixArt Imaging（原相科技）及相关设备厂商无隶属、代理、合作、赞助或背书关系。** SUPER 固件、烧录器与配置工具由项目维护者独立发布，均非厂商官方产品或服务，也不代表厂商的项目授权或认证。本仓库所称「正式版」仅指本项目的发布状态。

项目名称和文档中出现的 Oyrein、破荒·零（PONG ZERO）、PAW3950 等名称与标识归各自权利人所有，仅用于指明兼容设备、传感器或原厂固件基底。[oyrein.click](https://oyrein.click/) 链接仅用于指引设备配置，不代表厂商参与本项目开发或提供官方支持。

**SuperOyrein is an independent third-party open-source project. It is not affiliated with or acting on behalf of Oyrein, PixArt Imaging, or the relevant device manufacturers, and has no partnership, sponsorship, or endorsement from any of them.** The project maintainers publish the SUPER firmware, flasher, and configuration tools independently. These are not official vendor products or services, and no vendor authorization or certification of the project is implied. A formal release refers only to a release by this project.

Names and marks such as Oyrein, PONG ZERO, and PAW3950 belong to their respective rights holders and are used solely to identify compatible devices, sensors, or the stock firmware baseline. The link to [oyrein.click](https://oyrein.click/) is provided for device configuration and does not signify vendor involvement or official support.

### 2. 源码、发行附件与许可范围 / Source Code, Release Assets & Licensing

本仓库公开的是基于 SuperLamzu 的固件补丁源码和配套工具。自行构建需要准备对应型号和版本的原厂 APP。GitHub Releases 提供的 Windows 烧录器内置基于原厂固件制作的 SUPER 镜像，以及用于恢复的原厂镜像。[MIT 许可证](LICENSE)仅适用于本项目有权许可的代码和文档；原厂固件及第三方组件分别适用各自的权利和许可条款。详见 [NOTICE.md](NOTICE.md)。

The source repository provides firmware patches and supporting tools derived from SuperLamzu. Local builds require stock APP images for the applicable model and firmware version. The Windows flasher on GitHub Releases contains SUPER images based on stock firmware and stock recovery images. The [MIT License](LICENSE) covers only code and documentation that this project has the right to license. Stock firmware and third-party components remain subject to their respective rights and license terms. See [NOTICE.md](NOTICE.md).

<a name="风险与责任"></a>

### 3. 刷写、设备与数据风险 / Firmware, Device & Data Risks

通过 USB/HID 或无线快传写入固件及板载配置存在风险。请仅操作你有权修改的设备。刷写前，请核对鼠标和接收器的型号与固件版本，分别备份鼠标与接收器的原始数据和设置，并准备有线恢复材料。请自行评估并承担以下操作风险：

- 型号或版本不匹配、供电中断或连接中断，可能造成刷写失败、设备无法启动或配对，严重时无法通过 USB 恢复。
- 传感器、时序或无线参数变化可能影响追踪、回报稳定性、休眠唤醒及续航。
- 刷写可能导致板载档案、CPI 档位、按键映射、宏、配对信息或校准数据丢失。烧录器和快传工具不会自动备份设备数据，也不会自动回滚固件。恢复原厂固件不会自动找回刷写前的数据与配置。

本版通过离线检查；实际射频环境、断电恢复和长期稳定性仍需实机验收。

Writing firmware or onboard settings over USB/HID or wireless OTA carries inherent risks. Modify only devices you are authorized to modify. Before flashing, verify both device models and firmware versions, back up original data and settings from each device, and prepare a wired recovery method. Assess and assume the operational risks before proceeding. These include failed updates, loss of pairing, and devices that fail to start or cannot be recovered over USB; degraded tracking, report stability, wake behavior, or battery life; and loss of profiles, CPI stages, button mappings, macros, pairing data, or calibration. The flasher and OTA tools do not create backups or automatically roll back firmware. Restoring stock firmware does not automatically restore previous data or settings. This release has passed offline checks; radio performance in real environments, power interruption recovery, and long-term reliability still require hardware validation.

### 4. 技术支持、保修与责任限制 / Support, Warranty & Limitation of Liability

SUPER 固件和工具的问题请通过本仓库反馈。本项目不代表厂商或销售方，也不代为受理维修、保修、退换或 RMA。刷写第三方固件可能影响厂商保修或售后资格；具体以适用法律及厂商或销售方的有效条款为准。

在适用法律允许的范围内，本项目按现状提供，不作任何明示或默示担保，包括适销性、特定用途适用性及不侵权担保。对于因使用或无法使用本项目而产生的设备损坏、数据丢失或其他损失，项目维护者在适用法律允许的范围内不承担责任。本声明不排除或限制任何依法不得排除或限制的权利、救济或责任。

Report issues with SUPER firmware or tools through this repository. The project does not act on behalf of any vendor or seller and does not process repairs, warranties, returns, or RMAs. Flashing third-party firmware may affect warranty coverage or service eligibility, subject to applicable law and the applicable terms of the vendor or seller.

To the extent permitted by applicable law, this project is provided **“as is”**, without express or implied warranties, including warranties of merchantability, fitness for a particular purpose, and non-infringement. To the extent permitted by applicable law, the maintainers disclaim liability for device damage, data loss, and other losses arising from use of, or inability to use, the project. Nothing in this notice excludes or limits any right, remedy, or liability that cannot lawfully be excluded or limited.
