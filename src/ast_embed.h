/* ast_embed.h -- support for embedding a bash script's parsed AST in the
   shell binary. */

#if !defined (_AST_EMBED_H_)
#define _AST_EMBED_H_

#include <stdio.h>
#include "command.h"

#if defined (__GNUC__) || defined (__clang__)
#  define AST_HIDDEN __attribute__ ((visibility ("hidden")))
#else
#  define AST_HIDDEN
#endif

/* Non-zero when the shell should execute the compiled-in command list. */
extern int running_embedded_ast AST_HIDDEN;

/* Set by the hidden --dump-ast-c option. */
extern int dump_ast_c AST_HIDDEN;

/* Packer controls (available in a normal host bash). */
extern int ast_pack_mode AST_HIDDEN;
extern int ast_pack_blob AST_HIDDEN;
extern char *ast_pack_output AST_HIDDEN;

/* Generated-C embedding API (weak symbols in a stock bash). */
extern int ast_embedded_present (void) AST_HIDDEN;
extern int ast_embedded_count (void) AST_HIDDEN;
extern COMMAND *ast_embedded_command (int) AST_HIDDEN;

/* Appended encrypted AST payload API. */
extern int ast_packed_init (const char *) AST_HIDDEN;
extern int ast_packed_present (void) AST_HIDDEN;
extern int ast_packed_count (void) AST_HIDDEN;
extern COMMAND *ast_packed_take (int) AST_HIDDEN;
extern int ast_packed_load (void) AST_HIDDEN;

/* Pack a script's parsed AST into a copy of this executable (tail mode), or
   write a standalone burn-in blob for linking into .rodata. */
extern int ast_pack_script (const char *, const char *) AST_HIDDEN;
extern int ast_pack_blob_script (const char *, const char *) AST_HIDDEN;
extern int ast_pack_standalone_script (const char *, const char *, const char *) AST_HIDDEN;

/* Parse the script currently set up as bash input and write C code that
   rebuilds its top-level AST nodes to FP.  Returns 0 on success. */
extern int ast_dump_script_c (FILE *) AST_HIDDEN;

#endif /* _AST_EMBED_H_ */
