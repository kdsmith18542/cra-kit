// SPDX-License-Identifier: Apache-2.0
#ifndef CRA_H
#define CRA_H

#ifndef CRA_VERSION
#define CRA_VERSION "1.6.0"
#endif
#define CRA_EXIT_PASS 0
#define CRA_EXIT_POLICY_FAIL 2
#define CRA_EXIT_USAGE 3
#define CRA_EXIT_VERIFY_FAIL 4

// Each subcommand: argc/argv after subcommand name. Returns exit code.
int cmd_init(int argc, char **argv);
int cmd_sbom(int argc, char **argv);
int cmd_vex(int argc, char **argv);
int cmd_check(int argc, char **argv);
int cmd_verify(int argc, char **argv);
int cmd_sign(int argc, char **argv);
int cmd_diff(int argc, char **argv);
int cmd_keygen(int argc, char **argv);
int cmd_docs(int argc, char **argv);
int cmd_cbom(int argc, char **argv);
int cmd_dsse(int argc, char **argv);

void print_usage(void);

#endif
