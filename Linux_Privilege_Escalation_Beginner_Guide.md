# Linux Privilege Escalation — Beginner-Friendly Guide

> **Purpose:** A practical learning guide to understanding and assessing Linux privilege-escalation weaknesses in systems you own or are explicitly authorised to test.
>
> **Lab scope:** Run the commands and demonstrations only in an isolated VM, CTF, or approved assessment environment. Do not modify real system files, use another person's SSH keys, or test a production server without written permission.

---

## Table of Contents

1. [Introduction](#introduction)
2. [Episode 01 — Essential Basics](#episode-01--essential-basics)
   - [Linux privilege-escalation strategy](#linux-privilege-escalation-strategy)
   - [Privilege-escalation mind map](#privilege-escalation-mind-map)
   - [Linux privilege-escalation tools](#linux-privilege-escalation-tools)
3. [Episode 02 — Kernel Exploits](#episode-02--kernel-exploits)
4. [Episode 03 — Service Exploits](#episode-03--service-exploits)
5. [Episode 04 — Weak File Permissions](#episode-04--weak-file-permissions)
6. [Episode 05 — Backup SSH Keys](#episode-05--backup-ssh-keys)
7. [Episode 06 — Sudo Misconfiguration and Shell Escapes](#episode-06--sudo-misconfiguration-and-shell-escapes)
8. [Episode 07 — Abusing Intended Functionality](#episode-07--abusing-intended-functionality)
9. [Episode 08 — PATH, LD_PRELOAD, and LD_LIBRARY_PATH](#episode-08--path-ld_preload-and-ld_library_path)
10. [Episode 09 — Cron Job File Permissions](#episode-09--cron-job-file-permissions)
11. [Episode 10 — Wildcards and Filenames](#episode-10--wildcards-and-filenames)
12. [Episode 11 — SUID and SGID Shell Escapes](#episode-11--suid-and-sgid-shell-escapes)
13. [A Repeatable Enumeration Checklist](#a-repeatable-enumeration-checklist)
14. [Reporting Findings Clearly](#reporting-findings-clearly)
15. [Defensive Hardening Checklist](#defensive-hardening-checklist)
16. [Glossary](#glossary)
17. [Further Learning](#further-learning)

---

# Introduction

## What is Linux privilege escalation?

Linux privilege escalation occurs when a user obtains permissions beyond those originally assigned to that account.

For example:

- You log in as an ordinary user named `student`.
- The account can read its own files but cannot administer the operating system.
- A misconfiguration or software vulnerability allows that account to perform an operation with higher privileges.
- The account may then gain access to a more privileged account, such as `root`.

The goal of a Linux privilege-escalation assessment is to identify **why** the extra privilege is possible, demonstrate the security impact safely, and recommend a reliable fix.

## Understand the important users

| Account or identity | Meaning |
|---|---|
| `root` | The traditional Linux superuser. Its user ID (UID) is normally `0`. |
| Regular user | An account with permissions limited by its UID, groups, file permissions, and security controls. |
| Service account | An account used by an application or background service. It should normally have only the permissions it needs. |
| Group | A collection of users. File and directory permissions can be granted to a group. |

Check your current identity:

```bash
whoami                 # Prints the current username.
id                     # Shows UID, primary GID, and supplementary groups.
id -u                  # Prints the numeric user ID.
id -g                  # Prints the primary group ID.
groups                 # Lists the groups associated with your account.
```

A UID of `0` normally means the process is running with root identity. Do not rely only on the username: Linux permissions are based mainly on numeric IDs and process credentials.

## Real UID and effective UID

A process can have more than one relevant user identity:

- **Real UID (RUID):** The user who started the process.
- **Effective UID (EUID):** The identity used for most permission checks.
- **Saved set-user-ID (saved UID):** A value that can allow a process to switch back to a previously held effective identity in certain circumstances.

This distinction matters when studying SUID programs. A SUID-root executable may start with the invoking user's real UID but an effective UID of `0`.

Check a process's credentials from its status file when you have permission to inspect it:

```bash
cat /proc/$$/status | grep -E '^(Name|Uid|Gid):'
```

The `Uid:` line contains multiple UID values. The second value is the effective UID.

## A few Linux permission concepts

Linux permissions are commonly represented by three groups:

1. **Owner** — the user who owns the file.
2. **Group** — the group associated with the file.
3. **Others** — everyone else.

Each group can have read (`r`), write (`w`), and execute (`x`) permissions.

Example:

```text
-rwxr-x--- 1 root developers 1200 Dec 18 10:00 deploy.sh
```

This means:

- The owner is `root` and has read, write, and execute permissions.
- Members of `developers` have read and execute permissions.
- Other users have no permissions.

Useful commands:

```bash
ls -l file                  # Displays a file's permissions and ownership.
stat file                   # Displays detailed file metadata.
namei -l /path/to/file      # Shows permissions for every directory in a path.
getfacl file                # Displays Access Control List (ACL) permissions, if available.
```

**Important:** To access `/a/b/file`, a user normally needs execute/search permission on each parent directory (`/`, `/a`, and `/a/b`) as well as the necessary permission on the file itself.

## What does “root access” mean?

Root access gives a process extensive control over the operating system. It can often read protected files, change system configuration, manage users, and control services. Modern Linux security controls can still restrict a root process in some situations, but root should always be treated as highly privileged.

---

# Episode 01 — Essential Basics

This episode establishes a repeatable way to inspect a Linux machine. The original section title may contain the typo **“Esstional”**; the correct spelling is **“Essential.”**

## Linux privilege-escalation strategy

Do not start by running random exploit commands. First understand the machine, the account you have, and the permissions available to you.

A practical workflow is:

### Step 1 — Confirm your current access

```bash
whoami
id
hostname
pwd
```

Questions to answer:

- Which user am I?
- Which groups am I a member of?
- Which machine am I on?
- Which directory am I working in?

### Step 2 — Identify the operating system and kernel

```bash
uname -a                       # Kernel name, release, architecture, and other details.
cat /etc/os-release            # Distribution name and version, when available.
cat /proc/version              # Kernel build information.
arch                           # Machine architecture, such as x86_64.
```

Why it matters: kernel vulnerabilities and software packages depend on the distribution, version, architecture, and patch level.

### Step 3 — Inspect users, groups, and login information

```bash
getent passwd                 # Lists account records from configured name services.
getent group                  # Lists groups from configured name services.
who                           # Shows users currently logged in.
w                           # Shows logged-in users and activity.
last -a                       # Shows recent login records, if the log is available.
```

Do not assume every account in `/etc/passwd` is a human login account. Many are service accounts.

### Step 4 — Check sudo permissions

```bash
sudo -l
```

This asks `sudo` to list commands your current account is allowed to run. You may be asked for your password. Record the exact command, arguments, target user, and any tags such as `NOPASSWD` or `SETENV`.

A rule allowing one specific program is not automatically safe. Some programs can read or write arbitrary files, launch other programs, or open a shell.

### Step 5 — Inspect processes and services

```bash
ps auxww                      # Lists processes with full command lines.
systemctl --type=service --state=running  # Lists running services on systemd systems.
ss -lntup                     # Lists listening TCP/UDP sockets and associated processes, where permitted.
```

Look for:

- Services running as `root` when they do not need to.
- Custom scripts or binaries.
- Old or unusual software versions.
- Services listening only on localhost.
- Configuration files or scripts that ordinary users can modify.

### Step 6 — Inspect scheduled tasks

```bash
crontab -l                    # Lists your own cron jobs.
ls -la /etc/cron*             # Lists common system cron locations.
cat /etc/crontab              # Reads the system-wide crontab, if permitted.
systemctl list-timers --all   # Lists systemd timers on systems that use systemd.
```

A scheduled task becomes relevant when it runs with more privilege than you have and relies on a file or command you can influence.

### Step 7 — Search for unusual permissions

```bash
find / -type f -perm -4000 -print 2>/dev/null   # Finds SUID files.
find / -type f -perm -2000 -print 2>/dev/null   # Finds SGID files.
find / -writable -type f -print 2>/dev/null    # Finds files writable by your current account, subject to traversal limits.
getcap -r / 2>/dev/null                        # Lists files with Linux capabilities, when installed.
```

Large `find` searches can take time and may produce permission errors. The `2>/dev/null` part hides those error messages; it does not grant extra access.

### Step 8 — Review likely configuration and backup locations

Depending on the system and your authorisation, inspect locations such as:

```text
/etc/                  System configuration
/opt/                  Optional or locally installed software
/usr/local/            Locally installed programs and scripts
/var/backups/          Common backup location
/var/backup/           Another possible backup location
/home/                 User home directories
/tmp/                  Temporary files
```

A directory's name does not prove that it contains sensitive data. Confirm ownership, permissions, and the purpose of anything you find.

### Step 9 — Validate one finding at a time

For every possible weakness, ask:

1. Can my current user actually access or modify the relevant object?
2. Which account or process uses that object?
3. Does that process run with higher privileges?
4. Can I demonstrate the security impact without damaging the system?
5. What is the smallest reliable remediation?

### Step 10 — Record evidence

Save the command, relevant output, affected file or service, current permissions, and the security impact. Avoid collecting private information that is not required for the assessment.

## Privilege-escalation mind map

```text
                    LINUX PRIVILEGE ESCALATION
                               |
          +--------------------+--------------------+
          |                    |                    |
       System                Files                Execution
      information           and data              controls
          |                    |                    |
     - OS/kernel          - Weak permissions    - Sudo rules
     - Processes          - Backups             - SUID / SGID
     - Services           - SSH keys            - PATH lookup
     - Installed apps     - Sensitive configs   - Shell escapes
          |                    |                    |
          +--------------------+--------------------+
                               |
                         Scheduled work
                               |
                      - Cron jobs / timers
                      - Writable scripts
                      - Wildcard expansion
                      - Unsafe filenames
                               |
                               v
                    Validate safely in a lab
                               |
                               v
                    Explain impact and fix it
```

## Linux privilege-escalation tools

Tools can help with enumeration, but their output is a **list of leads**, not proof that a vulnerability exists.

| Tool | Main purpose | Beginner notes |
|---|---|---|
| `id`, `whoami`, `uname`, `ps`, `ss` | Basic manual enumeration | Usually already installed. Start here. |
| `find` | Search for files, permissions, ownership, and SUID/SGID bits | Learn the filters; broad searches can be noisy. |
| `sudo -l` | Show the current user's sudo rules | One of the highest-value early checks. |
| `getcap` | Find Linux file capabilities | A capability can grant a specific privileged operation without full root access. |
| `getfacl` | Inspect ACL permissions | Useful when standard `ls -l` output does not explain access. |
| **LinPEAS** | Automated Linux privilege-escalation enumeration | Produces extensive output. Review each result manually. |
| **Linux Exploit Suggester (LES)** | Compare kernel/system information with known vulnerability information | A match is only a candidate; verify distribution patches and prerequisites. |
| **pspy** | Observe processes and scheduled activity without requiring root | Useful in an authorised lab when cron activity is not obvious. |
| **GTFOBins** | Reference for how certain Unix binaries can be misused when permissions allow | Check the exact binary, execution context, and security controls. |
| **checksec** | Inspect binary security properties | Helps understand protections such as PIE, NX, RELRO, and stack canaries. |

### Tool-use rules

- Use tools only on systems you own or are authorised to assess.
- Prefer a trusted release from the tool's official project repository.
- Check what a script does before executing it, especially as root.
- Do not blindly run commands suggested by an automated scanner.
- Preserve the original output and confirm findings manually.
- Avoid uploading system files, credentials, or private keys to online analysis services.

---

# Episode 02 — Kernel Exploits

## What is the Linux kernel?

The **kernel** is the central part of an operating system. It manages hardware, memory, processes, devices, filesystems, and system calls.

Applications normally run with limited privileges and ask the kernel to perform protected operations. A kernel vulnerability can sometimes allow a local user to perform an operation they should not be able to perform.

## What is a kernel exploit?

A kernel exploit takes advantage of a security flaw in a particular kernel version or configuration. Some kernel vulnerabilities can lead to privilege escalation, but not every kernel vulnerability does.

A kernel version by itself is not enough to prove that a system is vulnerable. Linux distributions often backport security fixes without changing the upstream version number in the way a beginner might expect.

## Step 1 — Collect kernel and distribution information

```bash
uname -a
uname -r
cat /etc/os-release
cat /proc/version
```

Record:

- Distribution and release.
- Kernel release string.
- CPU architecture.
- Kernel build information.
- Whether the system appears to be a vendor-supported release.

## Step 2 — Check patch information

On Debian/Ubuntu-based systems, package information can help:

```bash
apt list --installed 2>/dev/null | grep -E '^linux-image|^linux-headers'
```

On RPM-based systems:

```bash
rpm -qa | grep -E '^kernel'
```

Package names and commands vary by distribution. Consult the distribution's security advisories for the exact installed package build.

## Step 3 — Research a possible vulnerability

When a scanner or reference suggests a possible kernel CVE, verify all of the following:

1. Does the vulnerability affect this kernel family and version range?
2. Has the distribution backported a fix?
3. Is the affected feature enabled in this kernel configuration?
4. Does the issue provide local privilege escalation, or does it have a different impact?
5. Are the exploit's architecture and prerequisites compatible with the machine?
6. Is there a vendor patch or safer supported upgrade?

Useful research sources include the distribution's security tracker, the NVD entry for a CVE, and the official kernel security information.

## Step 4 — Validate safely

Do not run an unknown kernel exploit on a production machine. Kernel proof-of-concept code can crash the system, corrupt data, or make it unavailable.

In a disposable VM:

- Take a snapshot first.
- Confirm the exact kernel build.
- Read the source code and prerequisites of any proof of concept.
- Use a lab specifically designed for that vulnerability.
- Record the result and restore the snapshot afterwards.

## Example assessment notes

```text
Finding: Kernel version may be affected by a local privilege-escalation CVE
Evidence: uname -r and distribution package build
Validation: Vendor advisory and patch status reviewed
Impact: Potential local privilege escalation if all prerequisites are met
Recommendation: Install the vendor-provided fixed kernel package and reboot
```

## Remediation

- Install security updates from the operating-system vendor.
- Reboot into the patched kernel when required.
- Remove unsupported kernels and obsolete distributions where practical.
- Use a supported long-term-support release where appropriate.
- Monitor security advisories and patch-management status.

**Key lesson:** A kernel version match is a lead, not proof. Verify the vendor's patch status before claiming that a kernel exploit applies.

---

# Episode 03 — Service Exploits

## What is a service?

A service is a program that runs in the background to provide a function, such as a web server, database, file-sharing service, or application worker.

On many Linux distributions, `systemd` manages services. Older systems may use another init system.

## Why can services create privilege-escalation risks?

A service may run as `root` or another privileged account. A weakness in the service's configuration, executable, script, or file access may allow a less-privileged user to influence privileged activity.

The important question is not simply “Is this service running?” It is:

> **Can my current user control something that a more privileged service trusts or executes?**

## Step 1 — List running services

```bash
systemctl --type=service --state=running
```

For one service:

```bash
systemctl status SERVICE_NAME
systemctl cat SERVICE_NAME
```

Replace `SERVICE_NAME` with a real service name from your lab. `systemctl cat` displays the unit file and any associated drop-in configuration that your account is allowed to read.

## Step 2 — Identify the service process and account

```bash
ps auxww | grep -i '[s]ervice-name'
```

You can also inspect process details:

```bash
ps -eo user,group,pid,ppid,cmd --sort=user
```

Look at the user and group columns. A service running as `root` deserves careful review, but root execution alone does not prove that it is vulnerable.

## Step 3 — Inspect executable and configuration permissions

For a discovered executable or script:

```bash
ls -l /path/to/program
namei -l /path/to/program
stat /path/to/program
```

For its configuration:

```bash
ls -l /path/to/config-file
namei -l /path/to/config-file
```

Questions:

- Is the executable writable by an ordinary user?
- Is a parent directory writable?
- Does the service load scripts, plugins, or configuration from a user-writable location?
- Does it execute commands using relative paths?
- Does it trust files in a temporary directory?

## Step 4 — Inspect local network listeners

```bash
ss -lntup
```

A service bound to `127.0.0.1` may only be reachable locally. This can still matter after a user gains a local account, but it is not automatically a privilege-escalation path.

## Common service weaknesses

| Weakness | Why it matters | What to verify |
|---|---|---|
| Root service runs a user-writable script | The script may be changed before the service runs it | Ownership, mode bits, ACLs, parent-directory permissions, execution schedule |
| Root service loads a user-writable configuration | Configuration may influence privileged behaviour | Which settings can be changed and whether the service reloads them |
| Unsafe plugin or module directory | A service may load code from an untrusted location | Search path, file ownership, and service account |
| Exposed local administration socket | Local users may be able to control the service | Socket ownership, group access, and documented access model |
| Vulnerable service software | A software flaw may permit unintended actions | Exact package build, vendor advisory, and affected feature |

## Example: a writable service script

Imagine a privileged service runs this script:

```text
/usr/local/sbin/maintenance.sh
```

The script is owned by `root`, but its permissions accidentally allow an ordinary user to write to it. If the service executes that script as root, the writable script creates a serious security risk.

For a safe assessment, prove the issue by documenting:

- The service runs as `root`.
- The service executes `/usr/local/sbin/maintenance.sh`.
- Your test account can write to that script or an unsafe parent directory.

Do not alter a real service script just to prove impact. In a disposable lab, use a harmless proof action and restore the original file afterwards.

## Remediation

- Run each service as a dedicated, unprivileged service account whenever possible.
- Make service binaries, scripts, and configuration files writable only by administrators.
- Protect parent directories as well as the files inside them.
- Use absolute executable paths in privileged scripts.
- Restrict plugin and module loading paths.
- Remove unnecessary services and keep installed software patched.

---

# Episode 04 — Weak File Permissions

## What are weak file permissions?

A file-permission weakness occurs when a user can read, modify, or execute a file beyond what the system's security design intended.

A particularly serious case is a file that is writable by an ordinary user but later used by a privileged process.

## Step 1 — Understand permission notation

Example:

```text
-rw-rw-r-- 1 root admins 500 Dec 18 10:00 settings.conf
```

The owner (`root`) and group (`admins`) can read and write. Other users can only read.

The numeric form for these permissions is commonly `664`:

- Owner: read + write = `6`.
- Group: read + write = `6`.
- Others: read = `4`.

Use `chmod` to change permissions and `chown` to change ownership, but do so only on files you own or in a lab where you are authorised to administer the system.

## Step 2 — Inspect important files

```bash
ls -l /etc/passwd /etc/shadow 2>/dev/null
stat /etc/passwd /etc/shadow 2>/dev/null
```

Normally:

- `/etc/passwd` is readable by ordinary users but should not be writable by them.
- `/etc/shadow` contains password-hash information and should be restricted.

Do not attempt to change real account records during an assessment. Record unexpected permissions and use a disposable lab to understand the impact.

## Step 3 — Search for writable files

A broad search can reveal files your account can write to:

```bash
find / -type f -writable -print 2>/dev/null
```

To focus on common locations:

```bash
find /etc /opt /usr/local /var -type f -writable -print 2>/dev/null
```

Review each result. Writable files in a user's own home directory are not necessarily a vulnerability. A file becomes interesting when a privileged service, scheduled task, or administrator relies on it.

## Step 4 — Inspect writable directories

```bash
find / -type d -writable -print 2>/dev/null
```

Writable directories can matter even when the file itself is protected. For example, a program may load a file from a directory where an ordinary user can replace or create entries.

Check parent-directory permissions:

```bash
namei -l /path/to/sensitive/file
```

## Step 5 — Check ACLs

Traditional permission bits may not tell the entire story.

```bash
getfacl /path/to/file
```

An ACL can grant an additional user or group access that is not obvious from a simple first look at `ls -l` output.

## Step 6 — Understand the security impact

Ask:

- Is the file used by a privileged process?
- Can an ordinary user modify the file or replace it?
- Does the process trust the file's contents?
- Is the file a script, executable, configuration, library, or scheduled-task input?

A writable file is not automatically a privilege-escalation vulnerability. The file's purpose and execution context determine the impact.

## Remediation

- Apply least-privilege ownership and permissions.
- Remove unnecessary write access from files and directories.
- Review ACLs as well as traditional mode bits.
- Protect parent directories against replacement attacks.
- Store privileged scripts and configuration in administrator-controlled locations.
- Audit permission changes and avoid broad permissions such as `777`.

---

# Episode 05 — Backup SSH Keys

## What are SSH keys?

SSH (Secure Shell) is commonly used to access Linux systems remotely. Public-key authentication uses a key pair:

- **Private key:** Kept secret by its owner. It is used to prove the user's identity.
- **Public key:** Can be shared with a server. It is commonly placed in the account's `~/.ssh/authorized_keys` file.

A private SSH key is sensitive authentication material. A backup containing a private key may be just as sensitive as the original key.

## Why can backup files matter?

Administrators sometimes create backups of home directories, configuration files, or SSH folders. If a backup is readable by an unintended user, it may disclose private keys or other credentials.

A backup can remain accessible even after the original file has been secured or deleted.

## Step 1 — Understand common SSH file names

Common names include:

| File | Typical meaning |
|---|---|
| `id_rsa` | RSA private key, if that key type is used |
| `id_ed25519` | Ed25519 private key, if that key type is used |
| `id_ecdsa` | ECDSA private key, if that key type is used |
| `id_rsa.pub` | Corresponding public key |
| `authorized_keys` | Public keys allowed to authenticate to that account |
| `known_hosts` | Records of remote host keys previously encountered |
| `config` | Per-user SSH client configuration |

Private keys can have arbitrary file names. Do not rely on this list as a complete inventory.

## Step 2 — Inspect SSH directory permissions

For your own account:

```bash
ls -la ~/.ssh
stat ~/.ssh
```

Typical secure permissions are:

- `.ssh` directory: accessible only to its owner (commonly `700`).
- Private key: readable only by its owner (commonly `600`).
- Public key: normally safe to share, though ownership and integrity still matter.

Exact requirements can vary by SSH client and policy, but private keys should not be broadly readable.

## Step 3 — Look for backup naming patterns in an authorised lab

Backup names vary. They may include suffixes such as `.bak`, `.old`, `.backup`, or a date. In an approved lab, you can inventory candidate files by name without exposing their contents:

```bash
find /home /opt /var/backups /var/backup -type f \
  \( -iname '*id_rsa*' -o -iname '*id_ed25519*' -o -iname '*id_ecdsa*' \
     -o -iname '*ssh*' -o -iname '*.bak' -o -iname '*.backup' \) \
  -print 2>/dev/null
```

Treat the output as leads. A file name does not prove that the file contains a valid private key.

## Step 4 — Review access without disclosing secrets

For a candidate file, inspect metadata first:

```bash
ls -l /path/to/candidate
stat /path/to/candidate
file /path/to/candidate
```

Do not paste private-key contents into reports, chat messages, screenshots, or online services. In an authorised lab, you can document the file's path, owner, permissions, and type without revealing the secret itself.

## Step 5 — Understand the impact

A readable private key may allow authentication as the key's owner to systems that still trust that key. The impact depends on:

- Whether the key is valid and unencrypted or whether its passphrase is known.
- Which account the public key is authorised for.
- Which hosts trust the public key.
- Whether additional controls, such as MFA or source restrictions, apply.

Do not use a discovered key to access a host unless that action is explicitly within the approved test scope.

## Remediation

- Restrict private-key permissions and backup access.
- Encrypt backups and protect the backup-encryption keys separately.
- Exclude unnecessary secrets from general-purpose backups.
- Rotate keys that may have been exposed.
- Remove obsolete public keys from `authorized_keys` and central key-management systems.
- Review backup retention and access logs.

---

# Episode 06 — Sudo Misconfiguration and Shell Escapes

## What is sudo?

`sudo` allows an authorised user to run a command with another user's privileges, commonly as `root`.

It is designed to provide controlled administrative access. A poorly designed rule may unintentionally grant much broader access than intended.

## Step 1 — List your sudo permissions

```bash
sudo -l
```

Example of a simplified rule:

```text
( root ) NOPASSWD: /usr/bin/some-program
```

Interpretation:

- `(root)` — the permitted command can run as root.
- `NOPASSWD` — sudo does not require a password for that rule.
- `/usr/bin/some-program` — the named program is permitted.

`NOPASSWD` does not automatically mean a vulnerability. The risk depends on what the allowed program can do.

## Step 2 — Understand common sudo rule details

| Detail | Meaning |
|---|---|
| `PASSWD` | Password authentication is required, subject to the rule and timestamp settings. |
| `NOPASSWD` | The matching command can run without a password prompt. |
| `SETENV` | May allow specified environment variables to be set for the command. |
| `NOEXEC` | Attempts to prevent a command from executing other programs; it is not a universal security boundary. |
| `RunAs` | Specifies which user or group the command may run as. |
| Command arguments | Some rules restrict the command to particular arguments. Exact matching behaviour matters. |

Always assess the actual rule as displayed by `sudo -l` and, where authorised, review the relevant sudoers configuration with an administrator.

## Step 3 — What is a shell escape?

Some programs are designed to open or process files, search text, edit content, or perform maintenance. A number of them also provide a feature that launches another command or shell.

If a user is allowed to run such a program as root, the program's extra feature may provide more access than the administrator intended.

This is called a **shell escape** when the program launches a shell or command interpreter from within its normal interface.

## Step 4 — Use GTFOBins as a reference

GTFOBins documents how certain Unix binaries can be used in unexpected ways when they are available with elevated permissions.

When reviewing a sudo rule:

1. Identify the exact permitted binary.
2. Confirm whether the installed version has the relevant feature.
3. Check whether the rule restricts arguments or environment variables.
4. Check whether the program can access files or launch other commands.
5. Reproduce the behaviour only in an approved lab.

Do not assume that every GTFOBins technique works on every distribution or version.

## Common examples to understand in a lab

These examples are intentionally limited to a disposable, authorised environment. They illustrate why unrestricted access to interactive or command-capable tools can be dangerous.

| Program type | Risk to investigate |
|---|---|
| Text editor | May provide a command feature or plugin that starts another program. |
| Pager (`less`, for example) | May provide an interactive command feature, depending on build and configuration. |
| File-search utility | May support executing a command for each match. |
| Interpreter | May execute arbitrary code, import modules, or start a subprocess. |
| Archiver | May invoke helper programs or process externally supplied paths and options. |

For example, granting unrestricted root execution of a general-purpose scripting interpreter usually gives much more authority than granting a narrow, fixed administrative operation.

## Step 5 — Safer sudo design

Prefer narrow administrative wrappers that:

- Accept only validated arguments.
- Use absolute paths for every executable.
- Do not invoke a shell unnecessarily.
- Do not read attacker-controlled configuration.
- Do not write to user-controlled directories.
- Have a small, understandable scope.

An administrator should test the wrapper with ordinary-user permissions and review its complete execution path.

## Remediation

- Remove unnecessary sudo rules.
- Avoid granting interactive editors, pagers, interpreters, or general-purpose file tools as root.
- Restrict allowed arguments and target users.
- Avoid `SETENV` unless it is genuinely required.
- Use a dedicated, narrowly scoped administrative program.
- Review sudoers files with `visudo` to reduce syntax mistakes.

---

# Episode 07 — Abusing Intended Functionality

## What does “intended functionality” mean?

A program may work exactly as designed but still be unsafe to grant to an untrusted user with elevated privileges.

For example:

- A backup utility is designed to archive files.
- An editor is designed to modify text.
- A service manager is designed to manage services.
- A scripting language is designed to execute code.

Those features are normal. The security problem appears when a privileged permission allows an ordinary user to control the program in a way that exceeds the administrator's intended task.

## The key idea: permission plus capability

Evaluate two things together:

1. **Permission:** Can the user run the program with higher privileges?
2. **Capability:** What can that program do once it is running?

A program that seems harmless when run as an ordinary user may be dangerous when it runs as root.

## Examples of risky intended features

| Program or feature | Intended purpose | Security question |
|---|---|---|
| Backup or archive utility | Create or extract archives | Can a user control paths, options, external helpers, or files processed by a privileged job? |
| Service manager | Start, stop, or inspect services | Can the allowed operation change a privileged service or its configuration? |
| Package-management tool | Install or maintain software | Does the permission allow installation of arbitrary packages or scripts? |
| Version-control client | Manage source code | Can hooks, external commands, or configuration influence privileged execution? |
| Scripting interpreter | Run scripts | Can the user supply arbitrary code or load untrusted modules? |
| Text editor or pager | View or change content | Can it open other files or start another program? |
| Container-management socket | Manage containers | Does access effectively grant host-level control? |

## Step-by-step assessment

### 1. Identify the permitted program

Use `sudo -l` and record the exact path and arguments. Also note whether the program is SUID, has capabilities, or is launched by a service or scheduled task.

### 2. Identify its normal features

Read the manual page:

```bash
man PROGRAM
PROGRAM --help
```

Replace `PROGRAM` with the relevant executable. Some programs have different options across versions, so compare the local version with its installed documentation.

### 3. Identify user-controlled inputs

Check whether the user controls:

- Command-line arguments.
- Files or directories being processed.
- Configuration files.
- Environment variables.
- Plugins, extensions, or modules.
- Current working directory.
- Files matched by wildcard expansion.

### 4. Trace the privilege boundary

Ask which operations are performed as the elevated account and which are performed as the original user. Do not infer the answer from a program's name alone.

### 5. Validate with a harmless proof

Use an approved lab and a non-destructive proof, such as showing the effective identity or writing a marker file in a temporary lab directory. Avoid changing accounts, system configuration, or production files.

## Example: a root-run backup task

A backup task may be intended to archive a specific directory. If an ordinary user can control the files or options that the task processes, the backup operation may behave differently from what its administrator expects.

The assessment should establish:

- Which account runs the backup.
- The exact command and working directory.
- Whether the user controls any input to the command.
- Whether those inputs can change the command's behaviour.

This leads naturally to the next episodes on `PATH`, cron jobs, wildcards, and filenames.

## Remediation

- Replace broad tool access with a narrow wrapper.
- Validate every argument and input path.
- Use fixed working directories and absolute executable paths.
- Clear or explicitly set environment variables.
- Avoid loading user-controlled plugins or configuration in privileged processes.
- Run the operation with the least privilege it needs.

---

# Episode 08 — PATH, LD_PRELOAD, and LD_LIBRARY_PATH

These three mechanisms are related to program and library lookup, but they are **not the same thing**.

## 1. PATH environment variable

`PATH` is a colon-separated list of directories that the shell searches when you type a command without giving its full path.

View it:

```bash
echo "$PATH"
```

Example:

```text
/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```

When you type:

```bash
whoami
```

the shell searches the directories in `PATH` in order until it finds an executable named `whoami`.

You can see the selected executable with:

```bash
command -v whoami
which whoami 2>/dev/null
```

### Why can PATH become a security issue?

Imagine a privileged script runs a command by its short name instead of its absolute path:

```bash
some-command
```

If the script uses an unsafe `PATH`, it may find an unintended executable before the legitimate one. A privileged process should not trust a directory that an ordinary user can modify.

### What to inspect

```bash
echo "$PATH"
```

For a privileged script, inspect the actual script and its execution environment. Look for commands called without absolute paths, such as `tar` instead of `/usr/bin/tar`.

Also check directory permissions:

```bash
printf '%s\n' "$PATH" | tr ':' '\n'
```

For each directory in the privileged process's `PATH`, determine who can write to it and whether it can be replaced or influenced.

### Safer design

A privileged script should set a known, safe path near the beginning, for example:

```bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
```

The exact list should match the system's requirements. For sensitive operations, using absolute paths is even clearer:

```bash
/usr/bin/id
/usr/bin/tar
```

## 2. LD_PRELOAD

`LD_PRELOAD` is a dynamic-linker environment variable. It can request that a specified shared library be loaded before other shared libraries when a dynamically linked program starts.

A shared library is reusable compiled code that programs can load to use functions supplied by that library.

View the variable:

```bash
echo "$LD_PRELOAD"
```

### Why can it matter?

A process may load library code before its normal program logic. If a privileged program accepts an unsafe library path from an untrusted environment, it may load code it should not trust.

However, Linux has **secure-execution behaviour** for privileged program execution. In secure contexts, the dynamic loader ignores or removes dangerous environment variables, including common uses of `LD_PRELOAD`. SUID and SGID execution commonly triggers this protection.

Therefore, do not assume that setting `LD_PRELOAD` will work against a SUID-root program. The exact execution context and loader behaviour matter.

### What to inspect

- Is the program dynamically linked?
- Does the program run in a secure-execution context?
- Does the environment survive the privilege boundary?
- Is a privileged wrapper explicitly preserving or reintroducing unsafe variables?
- Are trusted library paths and file permissions correctly configured?

Useful inspection commands:

```bash
file /path/to/program
ldd /path/to/program
```

Use `ldd` only on trusted local executables. For untrusted binaries, prefer safer static inspection tools such as `readelf` because executing or loading an untrusted binary can carry risk.

## 3. LD_LIBRARY_PATH

`LD_LIBRARY_PATH` is another dynamic-linker variable. It adds directories to the places where the dynamic loader searches for shared libraries.

View it:

```bash
echo "$LD_LIBRARY_PATH"
```

The risk is similar to `LD_PRELOAD`: a privileged program may load an unintended library if it trusts an unsafe library search path. Secure-execution rules also restrict this variable in privileged contexts.

## Compare the three mechanisms

| Mechanism | What it influences | Simple explanation |
|---|---|---|
| `PATH` | Executable lookup | Where the shell or a program searches for commands. |
| `LD_PRELOAD` | Library loading order | Which shared library is requested before normal libraries. |
| `LD_LIBRARY_PATH` | Library search directories | Where the dynamic linker looks for shared libraries. |

**Remember:** `PATH` is mainly about finding executable programs. `LD_PRELOAD` and `LD_LIBRARY_PATH` are about dynamic shared-library loading.

## Practical investigation checklist

1. Identify the privileged program or script.
2. Determine how it starts child commands and loads libraries.
3. Review whether it uses a trusted, fixed environment.
4. Check directory and file ownership for every executable and library path.
5. Verify the actual process behaviour in a lab; do not rely only on an environment-variable value printed by your interactive shell.

## Remediation

- Set a safe `PATH` in privileged scripts.
- Prefer absolute executable paths.
- Remove untrusted directories from privileged search paths.
- Do not preserve arbitrary environment variables through `sudo`.
- Keep privileged programs and their libraries in administrator-controlled directories.
- Use secure-execution protections correctly and do not weaken them for convenience.

---

# Episode 09 — Cron Job File Permissions

## What is cron?

`cron` is a scheduler that runs commands at specified times or intervals. A cron job can run as an ordinary user or as a privileged account, depending on where it is defined and how it is configured.

A **cron job** is not automatically vulnerable. It becomes interesting when a less-privileged user can influence a command or file that the scheduled task runs with more privilege.

## Step 1 — Inspect your own cron jobs

```bash
crontab -l
```

This shows the current user's crontab, not every system cron job.

## Step 2 — Inspect common system cron locations

```bash
ls -la /etc/cron.d/
ls -la /etc/cron.daily/
ls -la /etc/cron.hourly/
ls -la /etc/cron.weekly/
ls -la /etc/cron.monthly/
cat /etc/crontab
```

Access to some files may be restricted. Do not attempt to bypass those restrictions outside an authorised lab.

## Step 3 — Understand a system crontab entry

A typical system crontab line has fields like:

```text
minute hour day-of-month month day-of-week user command
```

Example:

```text
*/5 * * * * root /usr/local/sbin/maintenance.sh
```

Meaning:

- `*/5` — every five minutes.
- The remaining `*` fields — every hour, day, month, and weekday.
- `root` — run the command as root.
- `/usr/local/sbin/maintenance.sh` — the command or script to run.

The user field is present in system crontabs such as `/etc/crontab` and files under `/etc/cron.d`. A per-user crontab normally does not include that field.

## Step 4 — Inspect the executed script and its parent directories

For each relevant job:

```bash
ls -l /usr/local/sbin/maintenance.sh
namei -l /usr/local/sbin/maintenance.sh
stat /usr/local/sbin/maintenance.sh
```

Check:

- Who owns the script?
- Can your account write to it?
- Can your account write to its parent directory?
- Does it call other programs using relative paths?
- Does it process files from a directory that your account controls?
- Does it use unsafe wildcard patterns?

## Step 5 — Look for systemd timers too

Modern systems may use systemd timers instead of cron:

```bash
systemctl list-timers --all
```

For a timer or service you are authorised to inspect:

```bash
systemctl status NAME.timer
systemctl cat NAME.timer
systemctl cat NAME.service
```

Replace `NAME` with the relevant unit name.

## Step 6 — Observe activity

A process-monitoring tool such as `pspy` can help identify processes that appear briefly, including scheduled tasks. Use it only in an authorised lab and remember that it may produce a lot of output.

Manual monitoring is also possible:

```bash
watch -n 1 'ps -eo user,pid,ppid,cmd --sort=pid | tail -n 20'
```

This is a simple snapshot-based view, not a complete audit of every process that ran between refreshes.

## Lab reasoning example

Suppose a system job runs a root-owned maintenance script every five minutes. You discover that the script is writable by your ordinary lab account.

The security issue is the combination of:

1. The job runs as root.
2. The job executes the script.
3. Your account can modify the script before the next run.

In a disposable lab, demonstrate the issue with a harmless marker action, record the effective account under which it ran, and restore the original script.

## Remediation

- Make scheduled scripts and their parent directories writable only by administrators.
- Use absolute paths and a controlled `PATH`.
- Avoid processing untrusted files as root.
- Quote variables and use safe file-handling patterns.
- Use a dedicated unprivileged account for jobs that do not need root.
- Review both cron jobs and systemd timers.

---

# Episode 10 — Wildcards and Filenames

## What is a wildcard?

A wildcard is a pattern the shell can expand to match file names.

Common wildcard characters:

| Character | Meaning |
|---|---|
| `*` | Matches zero or more characters. |
| `?` | Matches one character. |
| `[abc]` | Matches one character from the listed set. |

For example:

```bash
ls *.txt
```

The shell expands `*.txt` into the names of matching files before `ls` receives the arguments.

## Why can wildcard expansion be risky?

Some programs interpret arguments beginning with a hyphen (`-`) as options. A file name can also begin with a hyphen.

If a privileged script uses a wildcard, a specially named file may be passed to the program as though it were an option. This is commonly called **option injection** or an **argument-injection** issue.

The shell does not know that a matching name was intended to be a file. It simply expands the wildcard and passes the resulting arguments to the program.

## A simple demonstration of expansion

Create a disposable directory and inspect how the shell expands a pattern:

```bash
mkdir -p ~/wildcard-lab
cd ~/wildcard-lab
touch report.txt notes.txt image.png
printf '<%s>\n' *
```

The output displays each matched name as a separate argument-like item. This is a safe way to understand expansion without changing system files.

Clean up the lab files afterwards:

```bash
cd ~
rm -r ~/wildcard-lab
```

Only remove the directory you created for this exercise.

## Why filenames beginning with a hyphen matter

A program may receive a name such as `-option` and interpret it as a command-line option rather than a normal file name.

A useful defensive convention is to insert `--` before file names when the program supports it:

```bash
some-command -- -filename
```

The `--` marker commonly tells a command-line program that subsequent arguments are operands, not options. Support varies, so check the program's manual page.

Another safer pattern is to use an explicit path:

```bash
some-command ./-filename
```

The `./` prefix makes the argument clearly look like a relative path rather than an option to many programs.

## The tar and cron connection

A common class of lab exercise involves a privileged scheduled task that runs an archive command over every item in a directory. If the task uses an unsafe wildcard and a program interprets matching filenames as options, the task may perform an unintended operation.

For an assessment, focus on proving the conditions rather than blindly trying a payload:

1. Identify the scheduled command.
2. Determine its execution account.
3. Record its working directory.
4. Identify how the wildcard is expanded.
5. Determine which program receives the expanded arguments.
6. Check whether filenames in that directory are controlled by an ordinary user.
7. Read the program's option-handling documentation.

A lab may use GNU `tar` because it has options that demonstrate why passing untrusted filenames to privileged archive commands can be dangerous. Keep any proof-of-concept in a disposable VM and use a harmless marker action rather than changing accounts or system configuration.

## Safer scripting patterns

For scripts that process files, avoid relying on ambiguous wildcard expansion. Safer approaches include:

- Use a fixed, administrator-controlled input directory.
- Use `--` when the command supports it.
- Use explicit paths, such as `./filename`.
- Use null-delimited file lists with tools that support them, such as `find -print0` and `xargs -0`.
- Quote variables so spaces and special characters remain part of a single argument.
- Validate every input path before processing it.

Example of null-delimited enumeration:

```bash
find /safe/input -type f -print0
```

This safely separates file names even when they contain spaces or newline characters. The program consuming the output must also support null-delimited input.

## Remediation

- Do not process attacker-controlled directories in privileged jobs.
- Use safe argument handling and option terminators where supported.
- Set a fixed working directory.
- Use an explicit file list rather than an unrestricted wildcard.
- Ensure the scheduled task's input directory is not writable by untrusted users.

---

# Episode 11 — SUID and SGID Shell Escapes

## What are SUID and SGID?

SUID and SGID are special permission bits on executable files.

- **SUID (Set User ID):** When an executable is run, it may use the file owner's effective UID.
- **SGID (Set Group ID):** When an executable is run, it may use the file's group ID as its effective group identity. On directories, SGID commonly affects the group ownership of newly created items.

A SUID executable owned by root can run with an effective UID of `0`, subject to filesystem, mount, kernel, and program behaviour.

SUID and SGID are not vulnerabilities by themselves. Many operating-system utilities legitimately use them. The risk comes from an unsafe program, unsafe configuration, or unnecessary special permission.

## Step 1 — Find SUID files

```bash
find / -type f -perm -4000 -print 2>/dev/null
```

The `4000` permission bit represents SUID.

## Step 2 — Find SGID files

```bash
find / -type f -perm -2000 -print 2>/dev/null
```

The `2000` permission bit represents SGID.

## Step 3 — Inspect a candidate

```bash
ls -l /path/to/program
stat /path/to/program
file /path/to/program
```

A SUID file may appear with an `s` in the owner's execute position:

```text
-rwsr-xr-x 1 root root 12345 Dec 18 10:00 example
```

The lowercase `s` indicates SUID is set and the owner-execute bit is also set. An uppercase `S` can appear when the special bit is set but the corresponding execute bit is not.

## Step 4 — Check whether the program is expected

Compare the candidate with the package manager's file list and the distribution's documentation. Be careful with custom binaries in locations such as `/usr/local/bin`, `/opt`, or an application directory.

Useful checks include:

```bash
file /path/to/program
strings /path/to/program | head
```

`strings` can reveal readable text embedded in a binary, but it does not explain the full program behaviour and may produce misleading clues.

## Step 5 — Understand shell escapes

Some programs have a feature that starts another process. If a privileged executable exposes that feature without dropping privileges safely, the new process may inherit elevated identity.

This is why unrestricted SUID permission on a general-purpose editor, interpreter, or file utility can be dangerous.

A shell started from a SUID program may drop elevated privileges by default. Shells differ in their handling of privilege changes. Bash, for example, has a privileged mode (`-p`) that changes how it handles effective IDs and certain environment settings. Do not assume that a normal shell launch preserves the effective UID.

For an approved lab, use a trusted reference such as GTFOBins to understand the behaviour of the exact binary and version. Confirm the program's ownership, special bit, and execution context before drawing a conclusion.

## Step 6 — Do not overlook Linux capabilities

Capabilities divide some traditional root privileges into smaller units. A program may have a capability without being SUID-root.

List capabilities:

```bash
getcap -r / 2>/dev/null
```

Examples of capability names include `cap_net_raw` and `cap_setuid`. The impact depends on the capability, the executable, and how the program uses it.

## Step 7 — Check mount and filesystem behaviour

SUID behaviour may be disabled on a filesystem mounted with the `nosuid` option. Therefore, the presence of a SUID bit does not always mean the process receives the file owner's effective UID.

An administrator can review mount options with:

```bash
findmnt -no TARGET,OPTIONS
```

## Remediation

- Remove SUID/SGID bits from programs that do not need them.
- Keep special-permission executables patched and package-managed.
- Avoid assigning SUID to general-purpose interpreters, editors, or scripting tools.
- Review file capabilities and remove unnecessary ones.
- Use dedicated service accounts and narrow capabilities when possible.
- Audit unexpected SUID/SGID changes.

---

# A Repeatable Enumeration Checklist

Use this checklist during an authorised Linux assessment. It is designed to reduce missed checks and keep your notes consistent.

## System information

```bash
whoami
id
hostname
uname -a
cat /etc/os-release
```

## Users and groups

```bash
getent passwd
getent group
who
```

## Sudo and privilege controls

```bash
sudo -l
```

## Processes, services, and ports

```bash
ps auxww
systemctl --type=service --state=running
ss -lntup
```

## Scheduled tasks

```bash
crontab -l
ls -la /etc/cron*
cat /etc/crontab
systemctl list-timers --all
```

## SUID, SGID, capabilities, and writable files

```bash
find / -type f -perm -4000 -print 2>/dev/null
find / -type f -perm -2000 -print 2>/dev/null
getcap -r / 2>/dev/null
find / -type f -writable -print 2>/dev/null
```

## Important paths and backups

Review, where authorised:

```text
/etc
/opt
/usr/local
/var/backups
/var/backup
/home
/tmp
```

## For every potential finding, record

```text
[ ] Finding title
[ ] Affected user, service, file, or executable
[ ] Current owner and permissions
[ ] Relevant process execution account
[ ] Exact command or configuration evidence
[ ] Preconditions and limitations
[ ] Safe validation result
[ ] Security impact
[ ] Recommended remediation
```

---

# Reporting Findings Clearly

A good penetration-testing report explains the weakness and its impact. It should not be a list of commands without context.

## Suggested finding format

### Finding: Privileged scheduled task uses a user-writable script

**Severity:** Determine severity using the assessment's agreed risk method and the actual impact.

**Affected component:** The scheduled maintenance task and its script.

**Description:** The scheduled task runs with elevated privileges and executes a script that an ordinary user can modify. This breaks the privilege boundary because the task trusts a file controlled by a less-privileged account.

**Evidence:** Include the relevant scheduled-task entry, file path, owner, permissions, and safe validation result. Redact secrets and unrelated personal data.

**Impact:** An attacker who already has the relevant local account may be able to influence operations performed by the privileged task. The precise impact depends on the task's permissions and behaviour.

**Recommendation:** Store the script in an administrator-controlled directory, restrict write access, protect every parent directory, and run the task under a dedicated account if root is not required.

## Evidence quality

Good evidence shows the cause of the weakness:

- Exact file path, binary, or service name.
- File owner, group, permissions, or ACL.
- Relevant sudo or scheduled-task rule.
- Account used by the process.
- A harmless proof that confirms the security impact.

Avoid including private SSH keys, password hashes, tokens, or complete sensitive configuration files in a report. Demonstrate exposure without reproducing the secret.

---

# Defensive Hardening Checklist

System owners can use this list to reduce common local privilege-escalation risks.

- [ ] Keep the operating system, kernel, services, and packages patched.
- [ ] Remove unsupported software and unnecessary services.
- [ ] Run services under dedicated, low-privilege accounts.
- [ ] Protect privileged scripts, executables, libraries, and configuration files.
- [ ] Protect parent directories as well as individual files.
- [ ] Review sudo permissions regularly and remove broad command access.
- [ ] Avoid granting elevated access to general-purpose interpreters and interactive tools.
- [ ] Use fixed `PATH` values and absolute executable paths in privileged scripts.
- [ ] Do not pass untrusted environment variables into privileged processes.
- [ ] Restrict private SSH keys and backups; rotate exposed keys.
- [ ] Review cron jobs and systemd timers.
- [ ] Avoid wildcard processing of attacker-controlled directories in privileged tasks.
- [ ] Audit SUID, SGID, and file capabilities.
- [ ] Monitor unexpected changes to privileged files and permissions.
- [ ] Keep logs and backups protected, tested, and access-controlled.

---

# Glossary

| Term | Meaning |
|---|---|
| ACL | Access Control List; additional permissions assigned to users or groups. |
| CVE | Common Vulnerabilities and Exposures; an identifier for a publicly recorded vulnerability. |
| Cron | A time-based job scheduler on Unix-like systems. |
| EUID | Effective User ID; the identity used for most process permission checks. |
| GID | Group ID; the numeric identity of a group. |
| Kernel | The central operating-system component that manages resources and system calls. |
| Least privilege | Giving an account or process only the permissions it needs. |
| LD_PRELOAD | Environment variable that can request early loading of a shared library. |
| LD_LIBRARY_PATH | Environment variable that adds directories to dynamic-library search paths. |
| PATH | Environment variable containing directories searched for executable commands. |
| Privilege escalation | Gaining permissions beyond those originally assigned. |
| RUID | Real User ID; generally identifies the user who started a process. |
| SGID | Set Group ID special permission bit. |
| SUID | Set User ID special permission bit. |
| `sudo` | A tool for running permitted commands as another user, often root. |
| UID | User ID; the numeric identity of a user. |
| Wildcard | A pattern such as `*` or `?` that can match file names. |

---

# Further Learning

Use official documentation and trusted references to deepen your understanding:

- **Linux manual pages:** `man`, `sudoers`, `cron`, `systemd`, `find`, `chmod`, `chown`, `execve`, and `ld.so`.
- **GTFOBins:** A reference for understanding how Unix binaries may behave when granted elevated permissions.
- **Linux capabilities documentation:** Learn how capabilities split traditional root privileges into smaller permissions.
- **Distribution security trackers:** Verify whether a kernel or package vulnerability is fixed in the exact vendor build.
- **NIST National Vulnerability Database (NVD):** Research CVE identifiers and vulnerability references.

## Final learning advice

Do not memorise payloads without understanding the permission boundary. For every episode, be able to explain these five points in your own words:

1. **What is the feature?** (For example, cron, SUID, sudo, or `PATH`.)
2. **What permission does it have?**
3. **What can the ordinary user control?**
4. **Why does that control affect a more privileged process?**
5. **How should an administrator fix it?**

When you can explain those five points and support them with clear evidence, you understand the underlying privilege-escalation issue rather than simply memorising a command.
