/* cc main.c -o example && ./example DIR cbom.json    (qrpscan on the PATH: cargo install qrpscan)
   Runs the scanner without a shell and leaves a CycloneDX CBOM in the file you name; read it with the JSON
   library you already have. POSIX; on Windows use CreateProcess the same way. */
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>

extern char **environ;

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s DIR CBOM.json\n", argv[0]);
        return 2;
    }
    char scanner[] = "qrpscan", command[] = "cbom", out[] = "--out";
    char *args[] = {scanner, command, argv[1], out, argv[2], NULL};
    pid_t pid;
    int status;
    if (posix_spawnp(&pid, args[0], NULL, NULL, args, environ) != 0 || waitpid(pid, &status, 0) < 0) {
        perror("qrpscan");
        return 2;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {   /* anything but 0: there is no result */
        fprintf(stderr, "qrpscan did not finish\n");
        return 2;
    }
    printf("wrote %s\n", argv[2]);
    return 0;
}
