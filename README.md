<img src="brand.png" width="64" alt="猫咪与蓝鱼">

# ScanDrop 扫描收件助手

在 Windows 电脑上接收打印机或复合机通过 FTP 上传的扫描件。安装一次后，Windows 服务随系统启动，关闭管理窗口也能接收文件。

**[下载 Windows x64 单文件版](https://github.com/dongfangyuzhi/ScanDrop/releases/latest/download/ScanDrop.exe)** · [完整包和校验值](https://github.com/dongfangyuzhi/ScanDrop/releases/latest) · [使用说明](使用说明.txt)

面向 Windows 10 / 11 x64。已在 Windows 11 专业版完成本机测试，其他版本尚未逐一验证。程序未签名，安装服务需要管理员权限，无需另外安装 Python。

## 首次配置

1. 打开 ScanDrop，设置独立的账号和密码，选择扫描专用文件夹。服务账户 LocalService 会获得该目录及其内容的修改权限。
2. 点击「应用并开启开机自启」。默认防火墙规则仅适用于专用和域网络。多台打印机位于同一子网时，「打印机 IP」可以留空。
3. 在打印机地址簿注册 FTP 目的地，按下表填写，然后试扫一页 PDF。

| 打印机设置 | 填写内容 |
| --- | --- |
| 服务器 | 与打印机同一局域网的电脑 IPv4 地址 |
| 端口 | 默认 21 |
| 账号、密码 | 与 ScanDrop 设置一致 |
| 远程路径 | / |
| 传输 | 被动模式，二进制 |

**仅限可信局域网。** FTP 账号、密码和文件均以明文传输，请勿对公网开放。电脑需保持唤醒。连接失败时先点击「环境检查」，核对网络类型和防火墙策略。被动数据端口为 TCP 51000–51010。

支持 PDF、JPEG、PNG、BMP、TIFF、XPS 等格式，重名自动编号。允许列出文件名，禁止下载和删除。需要临时文件改名的机型可能不兼容。

**停用时请点击「卸载服务」。** 关闭窗口不会停止服务。卸载后保留程序、配置、扫描件及目录权限。

## 从源码构建

在 Windows x64 安装 Python 3.12，进入仓库目录，在 PowerShell 执行以下命令。

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe test_apply.py
.\.venv\Scripts\python.exe main.py --test
.\.venv\Scripts\python.exe -m PyInstaller ScanDrop.spec
~~~

输出为 dist/ScanDrop.exe。界面测试模拟服务安装，FTP 测试只连接本机回环地址。依赖许可见 [ThirdParty.txt](ThirdParty.txt)。
