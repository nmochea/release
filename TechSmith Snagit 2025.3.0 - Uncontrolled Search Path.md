**Vulnerability Title**: TechSmith Snagit 2025.3.0 - Uncontrolled Search Path <br>
**Discovered by**: nmochea <br>
**Affected Version**: Snagit version 2025.3.0 and earlier<br>

### Vulnerability Details:
The Snagit application version `2025.3.0` for Windows **loaded** several missing DLL files, such as `wfapi.dll` and `ltsqlitex.dll`, without using an absolute path. Instead, it **relied** on the system DLL search order, which **included** directories listed in the `PATH` environment variable. Some of these directories **could be modified** by a normal user.

Rather than loading DLLs only from secure, administrator-protected locations like `%SystemRoot%\System32` or `%SystemRoot%\SysWOW64`, Snagit **attempted** to load them from user-controlled directories. This **included** paths added to the user-specific `PATH` variable, which any standard user **could change** without administrator rights. By default, a user **could create or download** the missing DLL files into a directory listed in `PATH`. Process Monitor **confirmed** that Snagit **tried** to load DLLs from these unprotected locations.

An attacker **could exploit** this behavior by placing a malicious DLL in a directory included in `PATH`. If Snagit **was executed** with elevated privileges, such as Administrator rights, the malicious DLL **was loaded** with the same privileges. This **resulted** in privilege escalation, potentially up to SYSTEM level. The attack **required** a writable directory in `PATH` that the attacker **could access**. Once the DLL **was planted**, the application **loaded** it and **executed** attacker-controlled code, such as creating a new administrator account or opening a reverse shell. Process Monitor **also confirmed** the successful loading of the malicious DLL.

**Application Flaw from User Environment**

If a user **downloaded** a malicious DLL, the system **was not automatically compromised**. This distinction **was important** to understanding the vulnerability.

When a user **attempted** to run a malicious executable, modern protections such as antivirus software, User Account Control (UAC), and user awareness **often blocked or warned** against it. In many cases, the file **remained on disk** without executing. In contrast, this DLL vulnerability **worked silently** because the user **ran** the trusted and digitally signed `snagit.exe`. Antivirus software **trusted** it, Windows **trusted** it, and the user **trusted** it. The malicious DLL **was loaded** into the memory of this trusted process and **inherited** all of its permissions without triggering security alerts.

All DLLs **were loaded** by the Windows system loader. Although the loader **performed** the loading, the Snagit application **controlled** the search context. Snagit **failed** to restrict the loader from searching insecure locations, such as user-writable directories. This initial search in an unsecured path **was the root cause** of the vulnerability.

The vulnerability **occurred** after the application **started** and **called** `LoadLibrary`. Even if Snagit **did not explicitly request** a malicious DLL, it **still inherited** the default DLL search order, which **included** insecure directories.

Snagit **could and should have mitigated** this issue by explicitly restricting DLL loading, for example by calling:

* `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`
* `SetDllDirectoryW(L"")`
* or using `LoadLibraryEx` with secure flags

These measures **would have prevented** DLLs from being loaded from user-controlled locations.

Here’s the corrected version in **simple words** and **past tense**:

### Steps to Reproduce
1. The latest version of Snagit **was downloaded and installed** from the official TechSmith website.
2. The **“Edit the environment variables for your account”** settings **were opened**.
3. A user-controlled directory, such as `D:\unsecured_dir`, **was added** to the user `PATH`.
4. An arbitrary DLL, such as `dwmapi.dll`, **was placed** in the `D:\unsecured_dir\` folder.
5. The Snagit application **was launched**.
6. The arbitrary DLL **was successfully loaded** by Snagit, which **caused** `calc.exe`, `cmd.exe`, and a spawned shell **to open**, indicating successful privilege escalation.

### Proof of Concept
A proof-of-concept video **was attached**, along with the DLL files **used for the proof of concept**.
<img width="1024" height="576" alt="image" src="https://github.com/user-attachments/assets/6e09a303-7761-4266-9d1e-46ae4b33efab" />

### Impact
This vulnerability could have lead to:
* **Arbitrary code execution**: Attackers **could have executed** malicious code by forcing the application to load a crafted DLL.
* **Privilege escalation**: If Snagit **was run** with elevated rights, the malicious DLL **was executed** with the same privileges, potentially reaching SYSTEM level.
* **Persistence**: Attackers **could have maintained** access by keeping the malicious DLL in a user-writable directory listed in `PATH`.
* **System compromise**: The attacker **could have created** administrative users, launched command shells, or **established** a reverse shell on the affected system.

### Advisory
https://web.archive.org/web/20250906064837/https://support.techsmith.com/hc/en-us/articles/115006435067-Snagit-Windows-Version-History

<img width="729" height="402" alt="image" src="https://github.com/user-attachments/assets/91044f87-e790-463d-8d88-4fb479a1d716" />

<img width="855" height="99" alt="image" src="https://github.com/user-attachments/assets/e406d858-6cd2-471c-9543-64b265f298e7" />

