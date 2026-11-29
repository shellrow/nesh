/* Audit child creation through Darwin's process event filter, including short-lived children. */
#include <sys/event.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int check(const char *binary, const char *group) {
    int gate[2], queue = kqueue();
    if (queue < 0 || pipe(gate))
        return 1;
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (!pid) {
        close(queue);
        close(gate[1]);
        char byte;
        if (read(gate[0], &byte, 1) != 1)
            _exit(2);
        close(gate[0]);
        if (!group) {
            pid_t grandchild = fork();
            if (!grandchild)
                _exit(0);
            int status;
            _exit(grandchild < 0 || waitpid(grandchild, &status, 0) != grandchild);
        }
        int sink = open("/dev/null", O_WRONLY);
        if (sink < 0 || dup2(sink, STDOUT_FILENO) < 0 || dup2(sink, STDERR_FILENO) < 0)
            _exit(2);
        close(sink);
        setenv("PATH", "", 1);
        if (group[0] == 's' && group[1] == 'o')
            execl(binary, "nesh", "--json", group, "--owners", (char *)NULL);
        else
            execl(binary, "nesh", "--json", group, (char *)NULL);
        _exit(2);
    }
    close(gate[0]);
    struct kevent event;
    EV_SET(&event, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_CLEAR, NOTE_EXIT | NOTE_FORK, 0, NULL);
    int ok = kevent(queue, &event, 1, NULL, 0, NULL) == 0 && write(gate[1], ".", 1) == 1;
    close(gate[1]);
    int spawned = 0;
    while (ok) {
        struct timespec timeout = {15, 0};
        int n = kevent(queue, NULL, 0, &event, 1, &timeout);
        if (n < 0 && errno == EINTR)
            continue;
        if (n != 1 || (event.flags & EV_ERROR)) {
            ok = 0;
            break;
        }
        spawned |= (event.fflags & NOTE_FORK) != 0;
        if (event.fflags & NOTE_EXIT)
            break;
    }
    if (!ok)
        kill(pid, SIGKILL);
    int status;
    ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 && ok;
    close(queue);
    if (!ok || spawned != (group == NULL)) {
        fprintf(stderr, "Unexpected subprocess audit result for %s (fork %d)\n",
                group ? group : "positive control", spawned);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *groups[] = {NULL, "interface", "address", "route", "neighbor", "socket", "dns", "stats", "capabilities"};
    if (argc != 2)
        return 2;
    for (size_t i = 0; i < sizeof(groups) / sizeof(*groups); i++)
        if (check(argv[1], groups[i]))
            return 1;
    puts("Verified single-process queries and a positive fork control with EVFILT_PROC");
    return 0;
}
