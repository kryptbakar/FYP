/* Native stand-in for the four helper programs that Elastic's Linux RTA scripts start. Elastic ships
 * them for x86-64 only, and the victim VM is arm64. Written from what the originals do when run, so
 * that a script starts the same programs with the same arguments and parents.
 *
 *   gcc -DDITTO  -o linux.ditto_and_spawn                rta_helper.c
 *   gcc -DPARENT -o linux_ditto_and_spawn_parent_child   rta_helper.c
 *   gcc -DCREATE -o create_file.elf                      rta_helper.c
 *   gcc -DNETCON -o netcon_exec_chain.elf                rta_helper.c
 */
#include <arpa/inet.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(DITTO) || defined(PARENT)
static void show(int from, int argc, char **argv) {
	for (int i = from; i < argc; i++) printf("argv[%2d]: %s\n", i, argv[i]);
}
#endif

#ifdef DITTO /* "childprocess CMD ARGS": the words joined, given to system(). Otherwise a shell. */
int main(int argc, char **argv) {
	if (argc > 2 && !strcmp(argv[1], "childprocess")) {
		size_t n = 1;
		for (int i = 2; i < argc; i++) n += strlen(argv[i]) + 1;
		char *cmd = calloc(n, 1);
		printf("Spawning child process %s\n", argv[2]);
		show(2, argc, argv);
		for (int i = 2; i < argc; i++) { strcat(cmd, argv[i]); strcat(cmd, " "); }
		system(cmd);
	} else {
		show(0, argc, argv);
		system("/bin/bash");
	}
	return 0;
}
#endif

#ifdef PARENT /* "childprocess 'CMD ARGS'": the one string split at spaces, forked and executed. */
int main(int argc, char **argv) {
	if (argc > 2 && !strcmp(argv[1], "childprocess")) {
		char *v[256]; int n = 0;
		printf("Spawning child process %s\n", argv[2]);
		for (char *t = strtok(strdup(argv[2]), " "); t && n < 255; t = strtok(NULL, " ")) v[n++] = t;
		v[n] = NULL;
		if (fork() == 0) { execvp(v[0], v); perror("execvp"); exit(1); }
		wait(NULL);
	} else {
		char *v[] = {"/bin/bash", NULL};
		show(0, argc, argv);
		execvp(v[0], v);
	}
	return 0;
}
#endif

#ifdef CREATE
int main(int argc, char **argv) {
	if (argc != 2) { fprintf(stderr, "Usage: %s <filepath>\n", argv[0]); return 1; }
	char dir[4096] = "", *d = dirname(strdup(argv[1]));
	if (*d == '/') strcpy(dir, "/");
	for (char *t = strtok(d, "/"); t; t = strtok(NULL, "/")) { strcat(dir, t); mkdir(dir, 0755); strcat(dir, "/"); }
	FILE *f = fopen(argv[1], "w");
	if (!f) { perror("Error creating file"); return 1; }
	fclose(f);
	printf("File '%s' created successfully\n", argv[1]);
	return 0;
}
#endif

#ifdef NETCON /* netcon -h IP -p PORT | exec -c CMD | chain -h IP -p PORT -c CMD */
int main(int argc, char **argv) {
	const char *mode = argc > 1 ? argv[1] : "", *h = NULL, *c = NULL; int p = 0, rc = 0;
	for (int i = 2; i + 1 < argc; i += 2) {
		if (!strcmp(argv[i], "-h")) h = argv[i + 1];
		else if (!strcmp(argv[i], "-p")) p = atoi(argv[i + 1]);
		else if (!strcmp(argv[i], "-c")) c = argv[i + 1];
	}
	if (strcmp(mode, "exec")) {
		if (!h || !p) { puts("Missing IP address or port"); return 1; }
		struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(p)};
		struct timeval t = {5, 0};
		int s = socket(AF_INET, SOCK_STREAM, 0);
		setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
		if (inet_pton(AF_INET, h, &a.sin_addr) != 1 || connect(s, (struct sockaddr *)&a, sizeof a)) {
			perror("Failed to connect");
			rc = strcmp(mode, "netcon") == 0;
		}
		close(s);
	}
	if (strcmp(mode, "netcon")) {
		if (!c) { puts("Missing command"); return 1; }
		fflush(stdout);
		if (fork() == 0) { execl("/bin/sh", "/bin/sh", "-c", c, NULL); _exit(127); }
		int st = 0;
		wait(&st);
		if (st) { printf("Failed to execute command: exit status %d\n", WEXITSTATUS(st)); rc = 1; }
	}
	return rc;
}
#endif
