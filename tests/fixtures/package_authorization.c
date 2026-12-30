/* Test-only authorization stand-in. Installed setuid ONLY in the disposable
 * no-NIC VM. Exercises the actual signed removal helper and dpkg; it does not
 * certify a desktop Polkit agent or simulate a password dialog. */
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "--disable-internal-agent") ||
        strcmp(argv[2], "/usr/lib/crx-local-analyzer/setup-ui/remove-package.py")) return 127;
    if (access("/home/reviewer/cancel-package-removal", F_OK) == 0) return 126;
    if (setgid(0) || setuid(0)) return 127;
    clearenv();
    char *args[] = {"/usr/lib/crx-local-analyzer/setup-ui/remove-package.py", NULL};
    execv(args[0], args);
    return 127;
}
