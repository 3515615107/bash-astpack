/* ast_pack.c -- serialize a parsed bash AST, encrypt it, append it to a
   copy of the shell binary, and load/deserialize it at startup. */

/* Copyright (C) 2026 Free Software Foundation, Inc.

   This file is part of GNU Bash, the Bourne Again SHell.

   Bash is free software: you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   Bash is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with Bash.  If not, see <http://www.gnu.org/licenses/>. */

#include "config.h"

#include "bashtypes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <fcntl.h>
#include <sys/stat.h>
#if defined (__linux__)
#  include <sys/prctl.h>
#  include <elf.h>
#  include <link.h>
#endif

#include "shell.h"
#include "command.h"
#include "execute_cmd.h"
#include "parser.h"
#include "input.h"
#include "ast_embed.h"

#define AST_PACK_TRAILER_SIZE	128
#define AST_PACK_MAGIC		"BASHAST4"
#define AST_PACK_VERSION	4
#define AST_BURN_HEADER_SIZE	128
#define AST_BURN_MAGIC		"ASTBURN4"
#define AST_BURN_VERSION	4
#define AST_DIR_MAGIC		"ASTD"
#define AST_DIR_VERSION		1
#define AST_KEY_GROUP_SIZE	4
#define AST_KEY_GROUPS_MAX	16
#define AST_KEY_MAX_LEN		(AST_KEY_GROUPS_MAX * AST_KEY_GROUP_SIZE)
#define AST_KEY_MIN_LEN		16
#define AST_KEY_RANDOM_MIN	24
#define AST_KEY_RANDOM_MAX	64
#define AST_ENV_HEADER_SIZE	128
#define AST_ENV_MAGIC		"ASTENV01"
#define AST_ENV_VERSION		1

#if defined (__GNUC__) || defined (__clang__)
#  define AST_WEAK __attribute__ ((weak))
#else
#  define AST_WEAK
#endif

/* Supplied by the generated object that burns the payload into .rodata. */
extern int bash_ast_burned_present (void) AST_WEAK AST_HIDDEN;
extern const unsigned char *bash_ast_burned_data (void) AST_WEAK AST_HIDDEN;
extern size_t bash_ast_burned_size (void) AST_WEAK AST_HIDDEN;

/* Supplied by the generated object carrying encrypted src/BASH_ENV.sh. */
extern const unsigned char *bash_env_baked_data (void) AST_WEAK AST_HIDDEN;
extern size_t bash_env_baked_size (void) AST_WEAK AST_HIDDEN;

int ast_pack_mode = 0;
int ast_pack_blob = 0;
char *ast_pack_output = (char *)NULL;

typedef struct {
  uint32_t offset;
  uint32_t length;
  uint32_t crc;
  int used;
} PACKED_CHUNK;

static int packed_present = 0;
static int packed_burned = 0;
static int packed_ready = 0;
static const char *packed_self_name = (const char *)NULL;
static PACKED_CHUNK *packed_chunks = (PACKED_CHUNK *)NULL;
static int packed_chunk_count = 0;
static unsigned char packed_master_key[32];
static unsigned char packed_nonce[12];
static const unsigned char *packed_payload_data = (const unsigned char *)NULL;
static size_t packed_payload_len = 0;
static unsigned char *packed_payload_owned = (unsigned char *)NULL;
static const unsigned char *burned_module_data = (const unsigned char *)NULL;
static size_t burned_module_size = 0;

/* **************************************************************** */
/*			Byte order and checksum helpers		    */
/* **************************************************************** */

static void
put_u32 (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

static uint32_t
get_u32 (const unsigned char *p)
{
  return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
	 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void
put_u64 (unsigned char *p, uint64_t v)
{
  put_u32 (p, (uint32_t)(v & 0xffffffffu));
  put_u32 (p + 4, (uint32_t)(v >> 32));
}

static uint64_t
get_u64 (const unsigned char *p)
{
  return (uint64_t)get_u32 (p) | ((uint64_t)get_u32 (p + 4) << 32);
}

static uint16_t
get_u16 (const unsigned char *p)
{
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t
crc32_buf (const unsigned char *p, size_t n)
{
  uint32_t crc;
  size_t i;
  int b;

  crc = 0xffffffffu;
  for (i = 0; i < n; i++)
    {
      crc ^= p[i];
      for (b = 0; b < 8; b++)
	crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
  return ~crc;
}

/* **************************************************************** */
/*			ChaCha20 stream cipher			    */
/* **************************************************************** */

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

#define CHACHA_QR(a, b, c, d) do { \
  (a) += (b); (d) ^= (a); (d) = ROTL32 ((d), 16); \
  (c) += (d); (b) ^= (c); (b) = ROTL32 ((b), 12); \
  (a) += (b); (d) ^= (a); (d) = ROTL32 ((d), 8); \
  (c) += (d); (b) ^= (c); (b) = ROTL32 ((b), 7); \
} while (0)

static void
chacha20_block (const unsigned char key[32], const unsigned char nonce[12],
		uint32_t counter, unsigned char out[64])
{
  uint32_t st[16], x[16];
  int i;

  st[0] = 0x61707865u;
  st[1] = 0x3320646eu;
  st[2] = 0x79622d32u;
  st[3] = 0x6b206574u;
  for (i = 0; i < 8; i++)
    st[4 + i] = get_u32 (key + i * 4);
  st[12] = counter;
  st[13] = get_u32 (nonce);
  st[14] = get_u32 (nonce + 4);
  st[15] = get_u32 (nonce + 8);

  memcpy (x, st, sizeof (x));
  for (i = 0; i < 10; i++)
    {
      CHACHA_QR (x[0], x[4], x[8], x[12]);
      CHACHA_QR (x[1], x[5], x[9], x[13]);
      CHACHA_QR (x[2], x[6], x[10], x[14]);
      CHACHA_QR (x[3], x[7], x[11], x[15]);
      CHACHA_QR (x[0], x[5], x[10], x[15]);
      CHACHA_QR (x[1], x[6], x[11], x[12]);
      CHACHA_QR (x[2], x[7], x[8], x[13]);
      CHACHA_QR (x[3], x[4], x[9], x[14]);
    }

  for (i = 0; i < 16; i++)
    put_u32 (out + i * 4, x[i] + st[i]);
}

static void
chacha20_xor (unsigned char *data, size_t len, const unsigned char key[32],
	      const unsigned char nonce[12])
{
  unsigned char block[64];
  uint32_t counter = 1;
  size_t i, j, n;

  for (i = 0; i < len; i += 64)
    {
      chacha20_block (key, nonce, counter++, block);
      n = len - i;
      if (n > 64)
	n = 64;
      for (j = 0; j < n; j++)
	data[i + j] ^= block[j];
    }
}

static void
derive_subkey (const unsigned char master[32], const unsigned char nonce[12],
	       uint32_t domain, unsigned char out[32])
{
  unsigned char block[64];
  chacha20_block (master, nonce, 0x80000000u ^ domain, block);
  memcpy (out, block, 32);
  memset (block, 0, sizeof (block));
}

static void
random_bytes (unsigned char *dst, size_t len)
{
  int fd;
  size_t got, i;
  ssize_t n;
  uint64_t s;

  fd = open ("/dev/urandom", O_RDONLY);
  if (fd >= 0)
    {
      got = 0;
      while (got < len)
	{
	  n = read (fd, dst + got, len - got);
	  if (n < 0 && errno == EINTR)
	    continue;
	  if (n <= 0)
	    break;
	  got += (size_t)n;
	}
      close (fd);
      if (got == len)
	return;
    }

  s = ((uint64_t)time ((time_t *)0) << 32) ^ (uint64_t)getpid () ^
      ((uint64_t)(uintptr_t)dst << 7);
  if (s == 0)
    s = 0x9e3779b97f4a7c15ULL;
  for (i = 0; i < len; i++)
    {
      s ^= s << 13;
      s ^= s >> 7;
      s ^= s << 17;
      dst[i] = (unsigned char)(s & 0xff);
    }
}

static uint64_t
key_next (uint64_t *state)
{
  uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

/* Derive the per-file key-group permutation and XOR mask schedule from the
   nonce and the random key length. */
static void
key_schedule (const unsigned char nonce[12], uint32_t key_len,
	      unsigned char perm[AST_KEY_GROUPS_MAX],
	      unsigned char mask[AST_KEY_MAX_LEN])
{
  uint64_t s;
  uint32_t i, j, ngroups;
  unsigned char tmp;

  s = 0x243f6a8885a308d3ULL ^ ((uint64_t)key_len * 0x9e3779b97f4a7c15ULL);
  for (i = 0; i < 12; i++)
    s = (s ^ (uint64_t)nonce[i]) * 0x100000001b3ULL;
  if (s == 0)
    s = 0x9e3779b97f4a7c15ULL;

  ngroups = (key_len + AST_KEY_GROUP_SIZE - 1) / AST_KEY_GROUP_SIZE;
  for (i = 0; i < ngroups; i++)
    perm[i] = (unsigned char)i;
  for (i = ngroups; i > 1; i--)
    {
      uint64_t r = key_next (&s);
      j = (uint32_t)(r % (uint64_t)i);
      tmp = perm[i - 1];
      perm[i - 1] = perm[j];
      perm[j] = tmp;
    }
  for (i = 0; i < key_len; i++)
    mask[i] = (unsigned char)(key_next (&s) & 0xff);
}

/* Split the variable-length key material into 4-byte groups, permute the
   groups, reverse the bytes inside each group, and XOR with a nonce-derived
   mask. */
static void
scramble_key (const unsigned char *key, uint32_t key_len,
	      const unsigned char nonce[12], unsigned char out[AST_KEY_MAX_LEN])
{
  unsigned char perm[AST_KEY_GROUPS_MAX];
  unsigned char mask[AST_KEY_MAX_LEN];
  uint32_t ngroups, slot, g, origin, glen, b, so;

  memset (out, 0, AST_KEY_MAX_LEN);
  if (key_len == 0 || key_len > AST_KEY_MAX_LEN)
    return;
  key_schedule (nonce, key_len, perm, mask);
  ngroups = (key_len + AST_KEY_GROUP_SIZE - 1) / AST_KEY_GROUP_SIZE;
  so = 0;
  for (slot = 0; slot < ngroups; slot++)
    {
      g = perm[slot];
      origin = g * AST_KEY_GROUP_SIZE;
      glen = key_len - origin;
      if (glen > AST_KEY_GROUP_SIZE)
	glen = AST_KEY_GROUP_SIZE;
      for (b = 0; b < glen; b++)
	out[so + b] = key[origin + (glen - 1 - b)] ^ mask[so + b];
      so += glen;
    }
  memset (mask, 0, sizeof (mask));
}

static void
unscramble_key (const unsigned char in[AST_KEY_MAX_LEN], uint32_t key_len,
		const unsigned char nonce[12], unsigned char key[AST_KEY_MAX_LEN])
{
  unsigned char perm[AST_KEY_GROUPS_MAX];
  unsigned char mask[AST_KEY_MAX_LEN];
  uint32_t ngroups, slot, g, origin, glen, b, so;

  memset (key, 0, AST_KEY_MAX_LEN);
  if (key_len == 0 || key_len > AST_KEY_MAX_LEN)
    return;
  key_schedule (nonce, key_len, perm, mask);
  ngroups = (key_len + AST_KEY_GROUP_SIZE - 1) / AST_KEY_GROUP_SIZE;
  so = 0;
  for (slot = 0; slot < ngroups; slot++)
    {
      g = perm[slot];
      origin = g * AST_KEY_GROUP_SIZE;
      glen = key_len - origin;
      if (glen > AST_KEY_GROUP_SIZE)
	glen = AST_KEY_GROUP_SIZE;
      for (b = 0; b < glen; b++)
	key[origin + (glen - 1 - b)] = in[so + b] ^ mask[so + b];
      so += glen;
    }
  memset (mask, 0, sizeof (mask));
}

/* SHA-256 KDF: derive the fixed 32-byte ChaCha20 key from variable-length
   random key material, the nonce, and a domain label. */
static uint32_t
sha_rotr (uint32_t x, int n)
{
  return (x >> n) | (x << (32 - n));
}

static uint32_t
sha_get_be32 (const unsigned char *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	 ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void
sha_put_be32 (unsigned char *p, uint32_t v)
{
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)v;
}

static void
sha256_compress (uint32_t state[8], const unsigned char block[64])
{
  static const uint32_t K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
  };
  uint32_t w[64];
  uint32_t a, b, c, d, e, f, g, h, s0, s1, t1, t2;
  int i;

  for (i = 0; i < 16; i++)
    w[i] = sha_get_be32 (block + i * 4);
  for (i = 16; i < 64; i++)
    {
      s0 = sha_rotr (w[i - 15], 7) ^ sha_rotr (w[i - 15], 18) ^ (w[i - 15] >> 3);
      s1 = sha_rotr (w[i - 2], 17) ^ sha_rotr (w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

  a = state[0]; b = state[1]; c = state[2]; d = state[3];
  e = state[4]; f = state[5]; g = state[6]; h = state[7];
  for (i = 0; i < 64; i++)
    {
      s1 = sha_rotr (e, 6) ^ sha_rotr (e, 11) ^ sha_rotr (e, 25);
      t1 = h + s1 + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
      s0 = sha_rotr (a, 2) ^ sha_rotr (a, 13) ^ sha_rotr (a, 22);
      t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
      h = g; g = f; f = e; e = d + t1;
      d = c; c = b; b = a; a = t1 + t2;
    }
  state[0] += a; state[1] += b; state[2] += c; state[3] += d;
  state[4] += e; state[5] += f; state[6] += g; state[7] += h;
  memset (w, 0, sizeof (w));
}

static void
sha256_master_key (const unsigned char *material, size_t material_len,
		   const unsigned char nonce[12], unsigned char out[32])
{
  static const unsigned char label[8] = {'B', 'A', 'S', 'H', 'A', 'S', 'T', '4'};
  uint32_t state[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  };
  unsigned char msg[128];
  size_t total, padded;
  uint64_t bits;
  int i, blocks;

  memset (msg, 0, sizeof (msg));
  memcpy (msg, material, material_len);
  total = material_len;
  memcpy (msg + total, nonce, 12);
  total += 12;
  memcpy (msg + total, label, 8);
  total += 8;
  msg[total] = 0x80;
  bits = (uint64_t)total * 8ULL;
  padded = ((total + 1 + 8 + 63) / 64) * 64;
  for (i = 0; i < 8; i++)
    msg[padded - 8 + i] = (unsigned char)(bits >> (56 - 8 * i));
  blocks = (int)(padded / 64);
  for (i = 0; i < blocks; i++)
    sha256_compress (state, msg + i * 64);
  for (i = 0; i < 8; i++)
    sha_put_be32 (out + i * 4, state[i]);
  memset (msg, 0, sizeof (msg));
  memset (state, 0, sizeof (state));
}

/* **************************************************************** */
/*			Serialization buffer			    */
/* **************************************************************** */

typedef struct {
  unsigned char *data;
  size_t len;
  size_t cap;
} AST_BUF;

static int
buf_reserve (AST_BUF *b, size_t extra)
{
  unsigned char *p;
  size_t ncap;

  if (extra > ((size_t)-1) - b->len)
    return 0;
  if (b->len + extra <= b->cap)
    return 1;

  ncap = b->cap ? b->cap : 256;
  while (ncap < b->len + extra)
    {
      if (ncap > ((size_t)-1) / 2)
	return 0;
      ncap *= 2;
    }
  p = (unsigned char *)realloc (b->data, ncap);
  if (p == 0)
    return 0;
  b->data = p;
  b->cap = ncap;
  return 1;
}

static int
buf_bytes (AST_BUF *b, const void *src, size_t n)
{
  if (!buf_reserve (b, n))
    return 0;
  if (n)
    memcpy (b->data + b->len, src, n);
  b->len += n;
  return 1;
}

static int
buf_u8 (AST_BUF *b, unsigned int v)
{
  unsigned char c = (unsigned char)(v & 0xff);
  return buf_bytes (b, &c, 1);
}

static int
buf_u32 (AST_BUF *b, uint32_t v)
{
  unsigned char t[4];
  put_u32 (t, v);
  return buf_bytes (b, t, 4);
}

static int
buf_i32 (AST_BUF *b, int v)
{
  return buf_u32 (b, (uint32_t)v);
}

static int
buf_u64 (AST_BUF *b, uint64_t v)
{
  unsigned char t[8];
  put_u64 (t, v);
  return buf_bytes (b, t, 8);
}

/* **************************************************************** */
/*			AST -> binary serialization		    */
/* **************************************************************** */

typedef struct {
  AST_BUF buf;
  int errors;
  unsigned char key[32];
  unsigned char nonce[12];
  uint32_t str_seq;
} AST_SER;

static int ser_command_ptr (AST_SER *, COMMAND *);
static int ser_cond_node (AST_SER *, COND_COM *);

/* Encrypt a nullable AST string individually, using a subkey derived from
   the current chunk key and string sequence number. */
static int
ser_cstr (AST_SER *s, const char *str)
{
  size_t n;
  uint32_t seq;
  unsigned char strkey[32];
  char *tmp;

  if (str == 0)
    return buf_u8 (&s->buf, 0);
  if (!buf_u8 (&s->buf, 1))
    return 0;
  n = strlen (str);
  if (n > 0xffffffffu)
    return 0;
  seq = s->str_seq++;
  if (!buf_u32 (&s->buf, (uint32_t)n))
    return 0;
  if (n == 0)
    return 1;

  tmp = (char *)malloc (n);
  if (tmp == 0)
    return 0;
  memcpy (tmp, str, n);
  derive_subkey (s->key, s->nonce, seq + 1, strkey);
  chacha20_xor ((unsigned char *)tmp, n, strkey, s->nonce);
  if (!buf_bytes (&s->buf, tmp, n))
    {
      memset (tmp, 0, n);
      free (tmp);
      memset (strkey, 0, sizeof (strkey));
      return 0;
    }
  memset (tmp, 0, n);
  free (tmp);
  memset (strkey, 0, sizeof (strkey));
  return 1;
}

static int
ser_word (AST_SER *s, WORD_DESC *w)
{
  if (w == 0)
    return buf_u8 (&s->buf, 0);
  if (!buf_u8 (&s->buf, 1))
    return 0;
  if (!ser_cstr (s, w->word))
    return 0;
  return buf_i32 (&s->buf, w->flags);
}

static int
ser_word_list (AST_SER *s, WORD_LIST *list)
{
  WORD_LIST *t;
  uint32_t n;

  for (n = 0, t = list; t; t = t->next)
    n++;
  if (!buf_u32 (&s->buf, n))
    return 0;
  for (t = list; t; t = t->next)
    if (!ser_word (s, t->word))
      return 0;
  return 1;
}

static int
redirectee_is_word (enum r_instruction ri)
{
  switch (ri)
    {
    case r_reading_until:
    case r_deblank_reading_until:
    case r_reading_string:
    case r_appending_to:
    case r_output_direction:
    case r_input_direction:
    case r_inputa_direction:
    case r_err_and_out:
    case r_append_err_and_out:
    case r_input_output:
    case r_output_force:
    case r_duplicating_input_word:
    case r_duplicating_output_word:
    case r_move_input_word:
    case r_move_output_word:
      return 1;
    case r_duplicating_input:
    case r_duplicating_output:
    case r_move_input:
    case r_move_output:
    case r_close_this:
      return 0;
    default:
      return 0;
    }
}

static int
ser_redirect_list (AST_SER *s, REDIRECT *list)
{
  REDIRECT *r;
  uint32_t n;
  int r1word, r2word;

  for (n = 0, r = list; r; r = r->next)
    n++;
  if (!buf_u32 (&s->buf, n))
    return 0;

  for (r = list; r; r = r->next)
    {
      if (!buf_i32 (&s->buf, (int)r->instruction) ||
	  !buf_i32 (&s->buf, r->rflags) ||
	  !buf_i32 (&s->buf, r->flags))
	return 0;

      r1word = (r->rflags & REDIR_VARASSIGN) != 0;
      if (!buf_u8 (&s->buf, r1word))
	return 0;
      if (r1word)
	{
	  if (!ser_word (s, r->redirector.filename))
	    return 0;
	}
      else if (!buf_i32 (&s->buf, r->redirector.dest))
	return 0;

      r2word = redirectee_is_word (r->instruction);
      if (!buf_u8 (&s->buf, r2word))
	return 0;
      if (r2word)
	{
	  if (!ser_word (s, r->redirectee.filename))
	    return 0;
	}
      else if (!buf_i32 (&s->buf, r->redirectee.dest))
	return 0;

      if (!ser_cstr (s, r->here_doc_eof))
	return 0;
    }
  return 1;
}

static int
ser_cond_node (AST_SER *s, COND_COM *c)
{
  if (c == 0)
    return buf_u8 (&s->buf, 0);
  if (!buf_u8 (&s->buf, 1))
    return 0;
  if (!buf_i32 (&s->buf, c->flags) ||
      !buf_i32 (&s->buf, c->line) ||
      !buf_i32 (&s->buf, c->type))
    return 0;
  if (!ser_word (s, c->op))
    return 0;
  if (!ser_cond_node (s, c->left))
    return 0;
  return ser_cond_node (s, c->right);
}

static int
ser_command_body (AST_SER *s, COMMAND *cmd)
{
  PATTERN_LIST *cl;
  uint32_t n;
  int i;

  if (!buf_u8 (&s->buf, (unsigned int)cmd->type) ||
      !buf_i32 (&s->buf, cmd->flags) ||
      !buf_i32 (&s->buf, 0))		/* command->line is unused */
    return 0;
  if (!ser_redirect_list (s, cmd->redirects))
    return 0;

  switch (cmd->type)
    {
    case cm_simple:
      {
	SIMPLE_COM *sc = cmd->value.Simple;
	if (!sc)
	  return 0;
	if (!buf_i32 (&s->buf, sc->flags) ||
	    !buf_i32 (&s->buf, sc->line) ||
	    !ser_word_list (s, sc->words) ||
	    !ser_redirect_list (s, sc->redirects))
	  return 0;
	return 1;
      }

    case cm_connection:
      {
	CONNECTION *cc = cmd->value.Connection;
	if (!cc)
	  return 0;
	if (!ser_command_ptr (s, cc->first) ||
	    !ser_command_ptr (s, cc->second) ||
	    !buf_i32 (&s->buf, cc->connector))
	  return 0;
	return 1;
      }

    case cm_for:
      {
	FOR_COM *fc = cmd->value.For;
	if (!fc)
	  return 0;
	if (!buf_i32 (&s->buf, fc->flags) ||
	    !buf_i32 (&s->buf, fc->line) ||
	    !ser_word (s, fc->name) ||
	    !ser_word_list (s, fc->map_list) ||
	    !ser_command_ptr (s, fc->action))
	  return 0;
	return 1;
      }

#if defined (SELECT_COMMAND)
    case cm_select:
      {
	SELECT_COM *sc = cmd->value.Select;
	if (!sc)
	  return 0;
	if (!buf_i32 (&s->buf, sc->flags) ||
	    !buf_i32 (&s->buf, sc->line) ||
	    !ser_word (s, sc->name) ||
	    !ser_word_list (s, sc->map_list) ||
	    !ser_command_ptr (s, sc->action))
	  return 0;
	return 1;
      }
#endif

    case cm_case:
      {
	CASE_COM *cc = cmd->value.Case;
	if (!cc)
	  return 0;
	if (!buf_i32 (&s->buf, cc->flags) ||
	    !buf_i32 (&s->buf, cc->line) ||
	    !ser_word (s, cc->word))
	  return 0;
	for (n = 0, cl = cc->clauses; cl; cl = cl->next)
	  n++;
	if (!buf_u32 (&s->buf, n))
	  return 0;
	for (cl = cc->clauses; cl; cl = cl->next)
	  {
	    if (!buf_i32 (&s->buf, cl->flags) ||
		!ser_word_list (s, cl->patterns) ||
		!ser_command_ptr (s, cl->action))
	      return 0;
	  }
	return 1;
      }

    case cm_while:
    case cm_until:
      {
	WHILE_COM *wc = cmd->value.While;
	if (!wc)
	  return 0;
	if (!buf_i32 (&s->buf, wc->flags) ||
	    !ser_command_ptr (s, wc->test) ||
	    !ser_command_ptr (s, wc->action))
	  return 0;
	return 1;
      }

    case cm_if:
      {
	IF_COM *ic = cmd->value.If;
	if (!ic)
	  return 0;
	if (!buf_i32 (&s->buf, ic->flags) ||
	    !ser_command_ptr (s, ic->test) ||
	    !ser_command_ptr (s, ic->true_case) ||
	    !ser_command_ptr (s, ic->false_case))
	  return 0;
	return 1;
      }

    case cm_group:
      {
	GROUP_COM *gc = cmd->value.Group;
	if (!gc)
	  return 0;
	return ser_command_ptr (s, gc->command);
      }

    case cm_subshell:
      {
	SUBSHELL_COM *sc = cmd->value.Subshell;
	if (!sc)
	  return 0;
	if (!buf_i32 (&s->buf, sc->flags) ||
	    !buf_i32 (&s->buf, sc->line) ||
	    !ser_command_ptr (s, sc->command))
	  return 0;
	return 1;
      }

    case cm_coproc:
      {
	COPROC_COM *cc = cmd->value.Coproc;
	if (!cc)
	  return 0;
	if (!buf_i32 (&s->buf, cc->flags) ||
	    !ser_cstr (s, cc->name) ||
	    !ser_command_ptr (s, cc->command))
	  return 0;
	return 1;
      }

#if defined (DPAREN_ARITHMETIC)
    case cm_arith:
      {
	ARITH_COM *ac = cmd->value.Arith;
	if (!ac)
	  return 0;
	if (!buf_i32 (&s->buf, ac->flags) ||
	    !buf_i32 (&s->buf, ac->line) ||
	    !ser_word_list (s, ac->exp))
	  return 0;
	return 1;
      }
#endif

#if defined (COND_COMMAND)
    case cm_cond:
      return ser_cond_node (s, cmd->value.Cond);
#endif

#if defined (ARITH_FOR_COMMAND)
    case cm_arith_for:
      {
	ARITH_FOR_COM *ac = cmd->value.ArithFor;
	if (!ac)
	  return 0;
	if (!buf_i32 (&s->buf, ac->flags) ||
	    !buf_i32 (&s->buf, ac->line) ||
	    !ser_word_list (s, ac->init) ||
	    !ser_word_list (s, ac->test) ||
	    !ser_word_list (s, ac->step) ||
	    !ser_command_ptr (s, ac->action))
	  return 0;
	return 1;
      }
#endif

    case cm_function_def:
      {
	FUNCTION_DEF *fd = cmd->value.Function_def;
	if (!fd)
	  return 0;
	if (!buf_i32 (&s->buf, fd->flags) ||
	    !buf_i32 (&s->buf, fd->line) ||
	    !ser_word (s, fd->name) ||
	    !ser_command_ptr (s, fd->command) ||
	    !buf_u8 (&s->buf, fd->source_file != 0))
	  return 0;
	return 1;
      }

    default:
      (void)i;
      s->errors++;
      return 0;
    }
}

static int
ser_command_ptr (AST_SER *s, COMMAND *cmd)
{
  if (cmd == 0)
    return buf_u8 (&s->buf, 0);
  if (!buf_u8 (&s->buf, 1))
    return 0;
  return ser_command_body (s, cmd);
}

/* **************************************************************** */
/*			Binary -> AST deserialization		    */
/* **************************************************************** */

typedef struct {
  const unsigned char *p;
  size_t len;
  size_t off;
  int error;
  unsigned char key[32];
  unsigned char nonce[12];
  uint32_t str_seq;
} AST_RD;

static int
rd_bytes (AST_RD *r, void *dst, size_t n)
{
  if (r->error || n > r->len - r->off)
    {
      r->error = 1;
      return 0;
    }
  if (n)
    memcpy (dst, r->p + r->off, n);
  r->off += n;
  return 1;
}

static int
rd_u8 (AST_RD *r, unsigned int *out)
{
  unsigned char c;
  if (!rd_bytes (r, &c, 1))
    return 0;
  *out = c;
  return 1;
}

static int
rd_u32 (AST_RD *r, uint32_t *out)
{
  unsigned char t[4];
  if (!rd_bytes (r, t, 4))
    return 0;
  *out = get_u32 (t);
  return 1;
}

static int
rd_i32 (AST_RD *r, int *out)
{
  uint32_t u;
  if (!rd_u32 (r, &u))
    return 0;
  *out = (int)u;
  return 1;
}

/* Return a malloc'd C string, or NULL for encoded NULL. */
static char *
rd_cstr (AST_RD *r)
{
  unsigned int has;
  uint32_t n, seq;
  char *s;
  unsigned char strkey[32];

  if (!rd_u8 (r, &has))
    return (char *)NULL;
  if (has == 0)
    return (char *)NULL;
  if (!rd_u32 (r, &n))
    return (char *)NULL;
  if (r->error || (size_t)n > r->len - r->off)
    {
      r->error = 1;
      return (char *)NULL;
    }
  seq = r->str_seq++;
  s = (char *)xmalloc ((size_t)n + 1);
  if (n)
    memcpy (s, r->p + r->off, n);
  s[n] = '\0';
  r->off += n;
  if (n)
    {
      derive_subkey (r->key, r->nonce, seq + 1, strkey);
      chacha20_xor ((unsigned char *)s, n, strkey, r->nonce);
      memset (strkey, 0, sizeof (strkey));
    }
  return s;
}

static WORD_DESC *
rd_word_ptr (AST_RD *r)
{
  unsigned int has;
  WORD_DESC *w;
  int flags;

  if (!rd_u8 (r, &has))
    return (WORD_DESC *)NULL;
  if (has == 0)
    return (WORD_DESC *)NULL;

  w = (WORD_DESC *)xmalloc (sizeof (WORD_DESC));
  w->word = rd_cstr (r);
  if (r->error || !rd_i32 (r, &flags))
    {
      if (w->word)
	free (w->word);
      free (w);
      return (WORD_DESC *)NULL;
    }
  w->flags = flags;
  return w;
}

static WORD_LIST *
rd_word_list (AST_RD *r)
{
  uint32_t n, i;
  WORD_LIST *head, **tail, *node;

  if (!rd_u32 (r, &n))
    return (WORD_LIST *)NULL;
  if (r->error || (size_t)n > r->len - r->off)
    {
      r->error = 1;
      return (WORD_LIST *)NULL;
    }

  head = (WORD_LIST *)NULL;
  tail = &head;
  for (i = 0; i < n; i++)
    {
      node = (WORD_LIST *)xmalloc (sizeof (WORD_LIST));
      node->next = (WORD_LIST *)NULL;
      node->word = rd_word_ptr (r);
      if (r->error)
	return (WORD_LIST *)NULL;
      *tail = node;
      tail = &node->next;
    }
  return head;
}

static REDIRECT *
rd_redirect_list (AST_RD *r)
{
  uint32_t n, i;
  REDIRECT *head, **tail, *node;
  int instr, rflags, flags, dest;
  unsigned int isword;

  if (!rd_u32 (r, &n))
    return (REDIRECT *)NULL;
  if (r->error || (size_t)n > r->len - r->off)
    {
      r->error = 1;
      return (REDIRECT *)NULL;
    }

  head = (REDIRECT *)NULL;
  tail = &head;
  for (i = 0; i < n; i++)
    {
      if (!rd_i32 (r, &instr) || !rd_i32 (r, &rflags) || !rd_i32 (r, &flags))
	return (REDIRECT *)NULL;
      if (instr < 0 || instr > (int)r_append_err_and_out)
	{
	  r->error = 1;
	  return (REDIRECT *)NULL;
	}
      node = (REDIRECT *)xmalloc (sizeof (REDIRECT));
      node->next = (REDIRECT *)NULL;
      node->instruction = (enum r_instruction)instr;
      node->rflags = rflags;
      node->flags = flags;
      node->here_doc_eof = (char *)NULL;

      if (!rd_u8 (r, &isword))
	return (REDIRECT *)NULL;
      if (isword)
	node->redirector.filename = rd_word_ptr (r);
      else
	{
	  if (!rd_i32 (r, &dest))
	    return (REDIRECT *)NULL;
	  node->redirector.dest = dest;
	}

      if (!rd_u8 (r, &isword))
	return (REDIRECT *)NULL;
      if (isword)
	node->redirectee.filename = rd_word_ptr (r);
      else
	{
	  if (!rd_i32 (r, &dest))
	    return (REDIRECT *)NULL;
	  node->redirectee.dest = dest;
	}

      node->here_doc_eof = rd_cstr (r);
      if (r->error)
	return (REDIRECT *)NULL;

      *tail = node;
      tail = &node->next;
    }
  return head;
}

static COMMAND *rd_command_ptr (AST_RD *);

#if defined (COND_COMMAND)
static COND_COM *
rd_cond_node (AST_RD *r)
{
  unsigned int has;
  COND_COM *c;
  int flags, line, type;

  if (!rd_u8 (r, &has))
    return (COND_COM *)NULL;
  if (has == 0)
    return (COND_COM *)NULL;
  if (!rd_i32 (r, &flags) || !rd_i32 (r, &line) || !rd_i32 (r, &type))
    return (COND_COM *)NULL;
  c = (COND_COM *)xmalloc (sizeof (COND_COM));
  c->flags = flags;
  c->line = line;
  c->type = type;
  c->op = rd_word_ptr (r);
  c->left = rd_cond_node (r);
  c->right = rd_cond_node (r);
  if (r->error)
    return (COND_COM *)NULL;
  return c;
}
#endif

static COMMAND *
rd_command_body (AST_RD *r)
{
  unsigned int type;
  int flags, unused_line;
  REDIRECT *redirects;
  COMMAND *c;

  if (!rd_u8 (r, &type) || !rd_i32 (r, &flags) || !rd_i32 (r, &unused_line))
    return (COMMAND *)NULL;
  redirects = rd_redirect_list (r);
  if (r->error)
    return (COMMAND *)NULL;

  c = (COMMAND *)xmalloc (sizeof (COMMAND));
  memset (c, 0, sizeof (COMMAND));
  c->type = (enum command_type)type;
  c->flags = flags;
  c->line = 0;
  c->redirects = redirects;

  switch (type)
    {
    case cm_simple:
      {
	SIMPLE_COM *sc = (SIMPLE_COM *)xmalloc (sizeof (SIMPLE_COM));
	memset (sc, 0, sizeof (SIMPLE_COM));
	if (!rd_i32 (r, &sc->flags) || !rd_i32 (r, &sc->line))
	  return (COMMAND *)NULL;
	sc->words = rd_word_list (r);
	if (r->error)
	  return (COMMAND *)NULL;
	sc->redirects = rd_redirect_list (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.Simple = sc;
	return c;
      }

    case cm_connection:
      {
	CONNECTION *cc = (CONNECTION *)xmalloc (sizeof (CONNECTION));
	cc->ignore = 0;
	cc->first = rd_command_ptr (r);
	cc->second = rd_command_ptr (r);
	if (!rd_i32 (r, &cc->connector) || r->error)
	  return (COMMAND *)NULL;
	c->value.Connection = cc;
	return c;
      }

    case cm_for:
      {
	FOR_COM *fc = (FOR_COM *)xmalloc (sizeof (FOR_COM));
	if (!rd_i32 (r, &fc->flags) || !rd_i32 (r, &fc->line))
	  return (COMMAND *)NULL;
	fc->name = rd_word_ptr (r);
	fc->map_list = rd_word_list (r);
	fc->action = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.For = fc;
	return c;
      }

#if defined (SELECT_COMMAND)
    case cm_select:
      {
	SELECT_COM *sc = (SELECT_COM *)xmalloc (sizeof (SELECT_COM));
	if (!rd_i32 (r, &sc->flags) || !rd_i32 (r, &sc->line))
	  return (COMMAND *)NULL;
	sc->name = rd_word_ptr (r);
	sc->map_list = rd_word_list (r);
	sc->action = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.Select = sc;
	return c;
      }
#endif

    case cm_case:
      {
	CASE_COM *cc = (CASE_COM *)xmalloc (sizeof (CASE_COM));
	uint32_t n, i;
	PATTERN_LIST *head, **tail, *cl;

	if (!rd_i32 (r, &cc->flags) || !rd_i32 (r, &cc->line))
	  return (COMMAND *)NULL;
	cc->word = rd_word_ptr (r);
	if (!rd_u32 (r, &n) || r->error || (size_t)n > r->len - r->off)
	  {
	    r->error = 1;
	    return (COMMAND *)NULL;
	  }
	head = (PATTERN_LIST *)NULL;
	tail = &head;
	for (i = 0; i < n; i++)
	  {
	    cl = (PATTERN_LIST *)xmalloc (sizeof (PATTERN_LIST));
	    cl->next = (PATTERN_LIST *)NULL;
	    if (!rd_i32 (r, &cl->flags))
	      return (COMMAND *)NULL;
	    cl->patterns = rd_word_list (r);
	    cl->action = rd_command_ptr (r);
	    if (r->error)
	      return (COMMAND *)NULL;
	    *tail = cl;
	    tail = &cl->next;
	  }
	cc->clauses = head;
	c->value.Case = cc;
	return c;
      }

    case cm_while:
    case cm_until:
      {
	WHILE_COM *wc = (WHILE_COM *)xmalloc (sizeof (WHILE_COM));
	if (!rd_i32 (r, &wc->flags))
	  return (COMMAND *)NULL;
	wc->test = rd_command_ptr (r);
	wc->action = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.While = wc;
	return c;
      }

    case cm_if:
      {
	IF_COM *ic = (IF_COM *)xmalloc (sizeof (IF_COM));
	if (!rd_i32 (r, &ic->flags))
	  return (COMMAND *)NULL;
	ic->test = rd_command_ptr (r);
	ic->true_case = rd_command_ptr (r);
	ic->false_case = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.If = ic;
	return c;
      }

    case cm_group:
      {
	GROUP_COM *gc = (GROUP_COM *)xmalloc (sizeof (GROUP_COM));
	gc->ignore = 0;
	gc->command = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.Group = gc;
	return c;
      }

    case cm_subshell:
      {
	SUBSHELL_COM *sc = (SUBSHELL_COM *)xmalloc (sizeof (SUBSHELL_COM));
	if (!rd_i32 (r, &sc->flags) || !rd_i32 (r, &sc->line))
	  return (COMMAND *)NULL;
	sc->command = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.Subshell = sc;
	return c;
      }

    case cm_coproc:
      {
	COPROC_COM *cc = (COPROC_COM *)xmalloc (sizeof (COPROC_COM));
	if (!rd_i32 (r, &cc->flags))
	  return (COMMAND *)NULL;
	cc->name = rd_cstr (r);
	cc->command = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.Coproc = cc;
	return c;
      }

#if defined (DPAREN_ARITHMETIC)
    case cm_arith:
      {
	ARITH_COM *ac = (ARITH_COM *)xmalloc (sizeof (ARITH_COM));
	if (!rd_i32 (r, &ac->flags) || !rd_i32 (r, &ac->line))
	  return (COMMAND *)NULL;
	ac->exp = rd_word_list (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.Arith = ac;
	return c;
      }
#endif

#if defined (COND_COMMAND)
    case cm_cond:
      c->value.Cond = rd_cond_node (r);
      if (r->error)
	return (COMMAND *)NULL;
      c->line = c->value.Cond ? c->value.Cond->line : 0;
      return c;
#endif

#if defined (ARITH_FOR_COMMAND)
    case cm_arith_for:
      {
	ARITH_FOR_COM *ac = (ARITH_FOR_COM *)xmalloc (sizeof (ARITH_FOR_COM));
	if (!rd_i32 (r, &ac->flags) || !rd_i32 (r, &ac->line))
	  return (COMMAND *)NULL;
	ac->init = rd_word_list (r);
	ac->test = rd_word_list (r);
	ac->step = rd_word_list (r);
	ac->action = rd_command_ptr (r);
	if (r->error)
	  return (COMMAND *)NULL;
	c->value.ArithFor = ac;
	return c;
      }
#endif

    case cm_function_def:
      {
	FUNCTION_DEF *fd = (FUNCTION_DEF *)xmalloc (sizeof (FUNCTION_DEF));
	unsigned int has_source;
	if (!rd_i32 (r, &fd->flags) || !rd_i32 (r, &fd->line))
	  return (COMMAND *)NULL;
	fd->name = rd_word_ptr (r);
	fd->command = rd_command_ptr (r);
	if (!rd_u8 (r, &has_source) || r->error)
	  return (COMMAND *)NULL;
	fd->source_file = has_source
	  ? savestring (dollar_vars[0] ? dollar_vars[0] : "")
	  : (char *)NULL;
	c->value.Function_def = fd;
	return c;
      }

    default:
      r->error = 1;
      return (COMMAND *)NULL;
    }
}

static COMMAND *
rd_command_ptr (AST_RD *r)
{
  unsigned int has;
  if (!rd_u8 (r, &has))
    return (COMMAND *)NULL;
  if (has == 0)
    return (COMMAND *)NULL;
  return rd_command_body (r);
}

/* **************************************************************** */
/*			Packer runtime interface		    */
/* **************************************************************** */

typedef struct {
  uint64_t offset;
  uint64_t len;
  uint32_t dir_len;
  uint32_t dir_crc;
  uint32_t key_len;
  unsigned char nonce[12];
  unsigned char key[AST_KEY_MAX_LEN];
} AST_TRAILER_INFO;

static int
open_self (const char *self_name)
{
  int fd;

  fd = open ("/proc/self/exe", O_RDONLY);
  if (fd < 0 && self_name)
    fd = open (self_name, O_RDONLY);
  return fd;
}

static int
read_full_at (int fd, unsigned char *buf, size_t len, off_t off)
{
  size_t got;
  ssize_t n;

  got = 0;
  while (got < len)
    {
      n = pread (fd, buf + got, len - got, off + (off_t)got);
      if (n < 0)
	{
	  if (errno == EINTR)
	    continue;
	  return 0;
	}
      if (n == 0)
	return 0;
      got += (size_t)n;
    }
  return 1;
}

#if defined (__linux__) && defined (PT_LOAD)
struct ast_main_bias_find {
  uintptr_t base;
  int found;
};

static int
ast_main_bias_cb (struct dl_phdr_info *info, size_t size, void *data)
{
  struct ast_main_bias_find *bf = (struct ast_main_bias_find *)data;
  (void)size;
  if (!bf->found)
    {
      bf->base = (uintptr_t)info->dlpi_addr;
      bf->found = 1;
    }
  return 1;
}
#endif

/* The packer keeps encrypted BASH_ENV.sh material so it can build prelude
   chunks for each output.  Packed executables do not need that copy: their
   prelude is already encrypted with the output's per-file key in the payload.
   Zero the packer-only blob in the copied output to avoid leaving an extra
   fixed-key representation behind. */
static int
wipe_baked_env_in_output (int out_fd, int in_fd)
{
  const unsigned char *blob;
  size_t blob_len;
  unsigned char eh[64];
  unsigned char *ph;
  uint64_t phoff, vaddr, blob_len64;
  uint16_t phentsize, phnum;
  int i;

  if (bash_env_baked_data == 0 || bash_env_baked_size == 0)
    return 1;
  blob = bash_env_baked_data ();
  blob_len = bash_env_baked_size ();
  if (blob == 0 || blob_len == 0)
    return 1;

#if defined (__linux__) && defined (PT_LOAD)
  {
    struct ast_main_bias_find bf;
    uint64_t p_offset, p_vaddr, p_filesz, foff;

    bf.base = 0;
    bf.found = 0;
    dl_iterate_phdr (ast_main_bias_cb, &bf);
    if (!bf.found || (uintptr_t)blob < bf.base)
      return 0;
    vaddr = (uint64_t)((uintptr_t)blob - bf.base);
    if (!read_full_at (in_fd, eh, sizeof (eh), 0))
      return 0;
    if (memcmp (eh, "\177ELF", 4) != 0 || eh[4] != 2 || eh[5] != 1)
      return 0;
    phoff = get_u64 (eh + 32);
    phentsize = get_u16 (eh + 54);
    phnum = get_u16 (eh + 56);
    if (phentsize != 56 || phnum == 0 || phnum > 1024)
      return 0;
    ph = (unsigned char *)malloc ((size_t)phnum * phentsize);
    if (ph == 0)
      return 0;
    if (!read_full_at (in_fd, ph, (size_t)phnum * phentsize, (off_t)phoff))
      {
	free (ph);
	return 0;
      }
    blob_len64 = (uint64_t)blob_len;
    for (i = 0; i < phnum; i++)
      {
	unsigned char *p = ph + (size_t)i * phentsize;
	if (get_u32 (p) != PT_LOAD)
	  continue;
	p_offset = get_u64 (p + 8);
	p_vaddr = get_u64 (p + 16);
	p_filesz = get_u64 (p + 32);
	if (vaddr >= p_vaddr && vaddr + blob_len64 >= vaddr &&
	    vaddr + blob_len64 <= p_vaddr + p_filesz)
	  {
	    unsigned char zeros[4096];
	    uint64_t rem;

	    foff = p_offset + (vaddr - p_vaddr);
	    memset (zeros, 0, sizeof (zeros));
	    rem = blob_len64;
	    while (rem > 0)
	      {
		size_t chunk = rem > sizeof (zeros) ? sizeof (zeros) : (size_t)rem;
		if (pwrite (out_fd, zeros, chunk, (off_t)foff) != (ssize_t)chunk)
		  {
		    free (ph);
		    return 0;
		  }
		foff += chunk;
		rem -= chunk;
	      }
	    free (ph);
	    return 1;
	  }
      }
    free (ph);
    return 0;
  }
#else
  (void)out_fd;
  (void)in_fd;
  (void)eh;
  (void)ph;
  (void)phoff;
  (void)vaddr;
  (void)blob_len64;
  (void)phentsize;
  (void)phnum;
  (void)i;
  return 1;
#endif
}

static int
read_trailer (int fd, off_t file_size, AST_TRAILER_INFO *ti)
{
  unsigned char tr[AST_PACK_TRAILER_SIZE];
  uint64_t area, off, len;
  uint32_t ver, flags;

  if (file_size < AST_PACK_TRAILER_SIZE)
    return 0;
  if (!read_full_at (fd, tr, sizeof (tr), file_size - AST_PACK_TRAILER_SIZE))
    return 0;
  if (memcmp (tr, AST_PACK_MAGIC, 8) != 0)
    return 0;
  ver = get_u32 (tr + 8);
  flags = get_u32 (tr + 12);
  if (ver != AST_PACK_VERSION || flags != 0)
    return 0;
  off = get_u64 (tr + 16);
  len = get_u64 (tr + 24);
  area = (uint64_t)file_size - AST_PACK_TRAILER_SIZE;
  if (off > area || len == 0 || len > area - off || off + len != area)
    return 0;

  ti->offset = off;
  ti->len = len;
  memcpy (ti->nonce, tr + 32, 12);
  ti->dir_len = get_u32 (tr + 44);
  memcpy (ti->key, tr + 48, AST_KEY_MAX_LEN);
  ti->dir_crc = get_u32 (tr + 112);
  ti->key_len = get_u32 (tr + 116);
  if (ti->dir_len == 0 || (uint64_t)ti->dir_len > len ||
      ti->key_len < AST_KEY_MIN_LEN || ti->key_len > AST_KEY_MAX_LEN)
    return 0;
  return 1;
}

static int
parse_burn_header (const unsigned char *raw, size_t rawlen,
		   uint64_t *offp, uint64_t *lenp,
		   unsigned char nonce[12], unsigned char key[AST_KEY_MAX_LEN],
		   uint32_t *key_lenp, uint32_t *dir_lenp, uint32_t *dir_crcp)
{
  uint64_t off, len;
  uint32_t ver, flags, key_len;

  if (raw == 0 || rawlen < AST_BURN_HEADER_SIZE)
    return 0;
  if (memcmp (raw, AST_BURN_MAGIC, 8) != 0)
    return 0;
  ver = get_u32 (raw + 8);
  flags = get_u32 (raw + 12);
  off = get_u64 (raw + 16);
  len = get_u64 (raw + 24);
  if (ver != AST_BURN_VERSION || flags != 0)
    return 0;
  if (off != AST_BURN_HEADER_SIZE || len == 0 ||
      len > (uint64_t)rawlen - off || off + len != (uint64_t)rawlen)
    return 0;
  key_len = get_u32 (raw + 116);
  if (key_len < AST_KEY_MIN_LEN || key_len > AST_KEY_MAX_LEN)
    return 0;
  *offp = off;
  *lenp = len;
  memcpy (nonce, raw + 32, 12);
  *dir_lenp = get_u32 (raw + 44);
  memcpy (key, raw + 48, AST_KEY_MAX_LEN);
  *dir_crcp = get_u32 (raw + 112);
  *key_lenp = key_len;
  if (*dir_lenp == 0 || (uint64_t)*dir_lenp > len)
    return 0;
  return 1;
}

static int
debugger_detected (void)
{
  int fd;
  char buf[4096];
  ssize_t n;
  char *p;

  fd = open ("/proc/self/status", O_RDONLY);
  if (fd < 0)
    return 0;
  n = read (fd, buf, sizeof (buf) - 1);
  close (fd);
  if (n <= 0)
    return 0;
  buf[n] = '\0';
  p = strstr (buf, "TracerPid:");
  if (p == 0)
    return 0;
  p += 10;
  while (*p == ' ' || *p == '\t')
    p++;
  return (*p != '\0' && *p != '0');
}

static void
harden_self (void)
{
#if defined (__linux__) && defined (PR_SET_DUMPABLE)
  prctl (PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

static int
anti_debug_check (void)
{
  if (debugger_detected ())
    {
      fprintf (stderr, "bash: execution blocked\n");
      return -1;
    }
  return 0;
}

static int
prepare_packed_directories (const unsigned char *payload, size_t payload_len,
			    const unsigned char nonce[12],
			    const unsigned char key[32],
			    uint32_t dir_len, uint32_t dir_crc)
{
  unsigned char dirkey[32];
  unsigned char *dir;
  uint32_t version, count, i, off, len, crc;
  size_t need;
  PACKED_CHUNK *chunks;

  if (dir_len == 0 || (size_t)dir_len > payload_len)
    return -1;
  dir = (unsigned char *)malloc (dir_len);
  if (dir == 0)
    return -1;
  memcpy (dir, payload, dir_len);
  derive_subkey (key, nonce, 0, dirkey);
  chacha20_xor (dir, dir_len, dirkey, nonce);
  memset (dirkey, 0, sizeof (dirkey));
  if (crc32_buf (dir, dir_len) != dir_crc)
    {
      memset (dir, 0, dir_len);
      free (dir);
      fprintf (stderr, "bash: embedded AST verification failed\n");
      return -1;
    }
  if (dir_len < 12 || memcmp (dir, AST_DIR_MAGIC, 4) != 0)
    goto bad;
  version = get_u32 (dir + 4);
  count = get_u32 (dir + 8);
  if (version != AST_DIR_VERSION || count > (dir_len - 12) / 12)
    goto bad;
  need = 12 + (size_t)count * 12;
  if (need != (size_t)dir_len)
    goto bad;

  chunks = count ? (PACKED_CHUNK *)xmalloc ((size_t)count * sizeof (PACKED_CHUNK)) : NULL;
  for (i = 0; i < count; i++)
    {
      off = get_u32 (dir + 12 + i * 12);
      len = get_u32 (dir + 12 + i * 12 + 4);
      crc = get_u32 (dir + 12 + i * 12 + 8);
      if (len == 0 || off < dir_len ||
	  (uint64_t)off + (uint64_t)len > (uint64_t)payload_len)
	goto bad_chunks;
      chunks[i].offset = off;
      chunks[i].length = len;
      chunks[i].crc = crc;
      chunks[i].used = 0;
    }
  memset (dir, 0, dir_len);
  free (dir);
  if (packed_chunks)
    free (packed_chunks);
  packed_chunks = chunks;
  packed_chunk_count = (int)count;
  memcpy (packed_master_key, key, 32);
  memcpy (packed_nonce, nonce, 12);
  packed_ready = 1;
  return 0;

bad_chunks:
  if (chunks)
    free (chunks);
bad:
  memset (dir, 0, dir_len);
  free (dir);
  fprintf (stderr, "bash: embedded AST verification failed\n");
  return -1;
}

#if defined (__linux__) && defined (PT_LOAD)
struct ast_burn_find {
  const unsigned char *data;
  size_t size;
};

static int
ast_burn_scan_cb (struct dl_phdr_info *info, size_t size, void *data)
{
  struct ast_burn_find *bf = (struct ast_burn_find *)data;
  int i;

  (void)size;
  for (i = 0; i < info->dlpi_phnum; i++)
    {
      const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
      const unsigned char *p;

      if (ph->p_type != PT_LOAD || ph->p_filesz < AST_BURN_HEADER_SIZE)
	continue;
      p = (const unsigned char *)(uintptr_t)(info->dlpi_addr + ph->p_vaddr);
      if (memcmp (p, AST_BURN_MAGIC, 8) == 0 &&
	  get_u32 (p + 8) == AST_BURN_VERSION)
	{
	  bf->data = p;
	  bf->size = (size_t)ph->p_filesz;
	  return 1;
	}
    }
  return 0;
}
#endif

int
ast_packed_init (const char *self_name)
{
  int fd;
  struct stat st;
  AST_TRAILER_INFO ti;
  const unsigned char *raw;
  size_t rawlen;
  uint64_t off, len;
  unsigned char nonce[12], key[AST_KEY_MAX_LEN];
  uint32_t key_len, dir_len, dir_crc;

  packed_self_name = self_name;
  packed_present = 0;
  packed_burned = 0;
  burned_module_data = (const unsigned char *)NULL;
  burned_module_size = 0;

  if (bash_ast_burned_present != 0 && bash_ast_burned_data != 0 &&
      bash_ast_burned_size != 0 && bash_ast_burned_present ())
    {
      raw = bash_ast_burned_data ();
      rawlen = bash_ast_burned_size ();
      if (parse_burn_header (raw, rawlen, &off, &len, nonce, key,
			     &key_len, &dir_len, &dir_crc))
	{
	  burned_module_data = raw;
	  burned_module_size = rawlen;
	  packed_burned = 1;
	  packed_present = 1;
	  harden_self ();
	  return 1;
	}
    }
#if defined (__linux__) && defined (PT_LOAD)
  else
    {
      struct ast_burn_find bf;
      bf.data = (const unsigned char *)NULL;
      bf.size = 0;
      dl_iterate_phdr (ast_burn_scan_cb, &bf);
      if (bf.data && bf.size >= AST_BURN_HEADER_SIZE &&
	  parse_burn_header (bf.data, bf.size, &off, &len, nonce, key,
			     &key_len, &dir_len, &dir_crc))
	{
	  burned_module_data = bf.data;
	  burned_module_size = bf.size;
	  packed_burned = 1;
	  packed_present = 1;
	  harden_self ();
	  return 1;
	}
    }
#endif

  fd = open_self (self_name);
  if (fd < 0)
    return 0;
  if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode) &&
      read_trailer (fd, st.st_size, &ti))
    {
      packed_present = 1;
      harden_self ();
    }
  close (fd);
  return packed_present;
}

int
ast_packed_present (void)
{
  return packed_present;
}

int
ast_packed_count (void)
{
  return packed_ready ? packed_chunk_count : 0;
}

COMMAND *
ast_packed_take (int i)
{
  PACKED_CHUNK *e;
  unsigned char *buf, chunk_key[32];
  size_t len;
  AST_RD rd;
  COMMAND *cmd;

  if (!packed_ready || i < 0 || i >= packed_chunk_count)
    return (COMMAND *)NULL;
  if (anti_debug_check () != 0)
    exit (EXECUTION_FAILURE);
  e = &packed_chunks[i];
  if (e->used)
    return (COMMAND *)NULL;
  e->used = 1;
  len = e->length;
  if ((uint64_t)e->offset + (uint64_t)len > (uint64_t)packed_payload_len)
    {
      fprintf (stderr, "bash: embedded AST verification failed\n");
      exit (EXECUTION_FAILURE);
    }
  buf = (unsigned char *)malloc (len);
  if (buf == 0)
    {
      fprintf (stderr, "bash: out of memory loading embedded AST\n");
      exit (EXECUTION_FAILURE);
    }
  memcpy (buf, packed_payload_data + e->offset, len);
  derive_subkey (packed_master_key, packed_nonce, (uint32_t)i + 1, chunk_key);
  chacha20_xor (buf, len, chunk_key, packed_nonce);
  if (crc32_buf (buf, len) != e->crc)
    {
      memset (buf, 0, len);
      free (buf);
      memset (chunk_key, 0, sizeof (chunk_key));
      fprintf (stderr, "bash: embedded AST verification failed\n");
      exit (EXECUTION_FAILURE);
    }

  memset (&rd, 0, sizeof (rd));
  rd.p = buf;
  rd.len = len;
  rd.off = 0;
  memcpy (rd.key, chunk_key, 32);
  memcpy (rd.nonce, packed_nonce, 12);
  rd.str_seq = 0;
  cmd = rd_command_ptr (&rd);
  if (rd.error || cmd == NULL || rd.off != rd.len)
    {
      if (cmd)
	dispose_command (cmd);
      memset (buf, 0, len);
      free (buf);
      memset (chunk_key, 0, sizeof (chunk_key));
      fprintf (stderr, "bash: embedded AST verification failed\n");
      exit (EXECUTION_FAILURE);
    }
  memset (buf, 0, len);
  free (buf);
  memset (chunk_key, 0, sizeof (chunk_key));
  return cmd;
}

int
ast_packed_load (void)
{
  int fd;
  struct stat st;
  AST_TRAILER_INFO ti;
  const unsigned char *raw;
  unsigned char *buf;
  size_t rawlen;
  uint64_t off, len;
  unsigned char nonce[12], scrambled[AST_KEY_MAX_LEN];
  unsigned char material[AST_KEY_MAX_LEN], key[32];
  uint32_t key_len, dir_len, dir_crc;

  if (!packed_present)
    return -1;
  if (packed_ready)
    return 0;
  if (anti_debug_check () != 0)
    return -1;

  if (packed_burned)
    {
      if (burned_module_data == 0 || burned_module_size == 0)
	{
	  fprintf (stderr, "bash: embedded AST verification failed\n");
	  return -1;
	}
      raw = burned_module_data;
      rawlen = burned_module_size;
      if (!parse_burn_header (raw, rawlen, &off, &len, nonce, scrambled,
			      &key_len, &dir_len, &dir_crc))
	{
	  fprintf (stderr, "bash: embedded AST verification failed\n");
	  return -1;
	}
      if (len > (uint64_t)((size_t)-1))
	{
	  fprintf (stderr, "bash: embedded AST verification failed\n");
	  return -1;
	}
      unscramble_key (scrambled, key_len, nonce, material);
      sha256_master_key (material, key_len, nonce, key);
      if (prepare_packed_directories (raw + off, (size_t)len, nonce, key,
				      dir_len, dir_crc) != 0)
	{
	  memset (material, 0, sizeof (material));
	  memset (key, 0, sizeof (key));
	  return -1;
	}
      packed_payload_data = raw + off;
      packed_payload_len = (size_t)len;
      packed_payload_owned = (unsigned char *)NULL;
      memset (material, 0, sizeof (material));
      memset (key, 0, sizeof (key));
      return 0;
    }

  fd = open_self (packed_self_name);
  if (fd < 0)
    {
      fprintf (stderr, "bash: embedded AST verification failed\n");
      return -1;
    }
  if (fstat (fd, &st) != 0 || !S_ISREG (st.st_mode) ||
      !read_trailer (fd, st.st_size, &ti))
    {
      close (fd);
      fprintf (stderr, "bash: embedded AST verification failed\n");
      return -1;
    }
  if (ti.len > (uint64_t)((size_t)-1))
    {
      close (fd);
      fprintf (stderr, "bash: embedded AST verification failed\n");
      return -1;
    }
  buf = (unsigned char *)malloc ((size_t)ti.len);
  if (buf == 0)
    {
      close (fd);
      fprintf (stderr, "bash: out of memory loading embedded AST\n");
      return -1;
    }
  if (!read_full_at (fd, buf, (size_t)ti.len, (off_t)ti.offset))
    {
      close (fd);
      free (buf);
      fprintf (stderr, "bash: embedded AST verification failed\n");
      return -1;
    }
  close (fd);
  unscramble_key (ti.key, ti.key_len, ti.nonce, material);
  sha256_master_key (material, ti.key_len, ti.nonce, key);
  if (prepare_packed_directories (buf, (size_t)ti.len, ti.nonce, key,
				  ti.dir_len, ti.dir_crc) != 0)
    {
      free (buf);
      memset (material, 0, sizeof (material));
      memset (key, 0, sizeof (key));
      return -1;
    }
  packed_payload_data = buf;
  packed_payload_len = (size_t)ti.len;
  packed_payload_owned = buf;
  memset (material, 0, sizeof (material));
  memset (key, 0, sizeof (key));
  return 0;
}

/* **************************************************************** */
/*			Packer (host bash)			    */
/* **************************************************************** */

static int
write_all (int fd, const unsigned char *buf, size_t len)
{
  size_t done;
  ssize_t n;

  done = 0;
  while (done < len)
    {
      n = write (fd, buf + done, len - done);
      if (n < 0)
	{
	  if (errno == EINTR)
	    continue;
	  return 0;
	}
      done += (size_t)n;
    }
  return 1;
}

static int
copy_fd (int in, int out)
{
  unsigned char buf[65536];
  ssize_t n;

  if (lseek (in, 0, SEEK_SET) < 0)
    return 0;
  while ((n = read (in, buf, sizeof (buf))) > 0)
    if (!write_all (out, buf, (size_t)n))
      return 0;
  return n == 0;
}

/* Prefer a project-local src/BASH_ENV.sh next to the running packer's bin/
   directory so editing the source file takes effect without rebuilding.
   When the packer is copied standalone elsewhere, fall back to the encrypted
   copy baked into it at build time. */
static int
load_external_bash_env (char **out, size_t *outlen)
{
#if defined (__linux__)
  char path[4096];
  ssize_t n;
  char *slash, *slash2;
  int fd;
  struct stat st;
  size_t len;
  char *buf;

  *out = (char *)NULL;
  *outlen = 0;
  n = readlink ("/proc/self/exe", path, sizeof (path) - 1);
  if (n <= 0 || n >= (ssize_t)sizeof (path) - 1)
    return 0;
  path[n] = '\0';
  slash = strrchr (path, '/');
  if (slash == 0)
    return 0;
  *slash = '\0';
  slash2 = strrchr (path, '/');
  if (slash2 == 0)
    return 0;
  *slash2 = '\0';
  if (strlen (path) + sizeof ("/src/BASH_ENV.sh") >= sizeof (path))
    return 0;
  strcat (path, "/src/BASH_ENV.sh");
  fd = open (path, O_RDONLY);
  if (fd < 0)
    {
      if (errno == ENOENT || errno == ENOTDIR)
	return 0;
      return -1;
    }
  if (fstat (fd, &st) != 0 || !S_ISREG (st.st_mode) || st.st_size < 0)
    {
      close (fd);
      return 0;
    }
  if ((uint64_t)st.st_size > 64ULL * 1024 * 1024)
    {
      close (fd);
      return -1;
    }
  len = (size_t)st.st_size;
  buf = (char *)malloc (len + 1);
  if (buf == 0)
    {
      close (fd);
      return -1;
    }
  if (len != 0 && !read_full_at (fd, (unsigned char *)buf, len, 0))
    {
      memset (buf, 0, len);
      free (buf);
      close (fd);
      return -1;
    }
  close (fd);
  buf[len] = '\0';
  *out = buf;
  *outlen = len;
  return 1;
#else
  (void)out;
  (void)outlen;
  return 0;
#endif
}

static int
load_baked_bash_env (char **out, size_t *outlen)
{
  const unsigned char *raw;
  size_t rawlen, len;
  uint64_t plen, elen;
  uint32_t ver, flags, crc, key_len;
  unsigned char nonce[12], scrambled[AST_KEY_MAX_LEN];
  unsigned char material[AST_KEY_MAX_LEN], key[32];
  unsigned char *plain;

  *out = (char *)NULL;
  *outlen = 0;

  {
    int er = load_external_bash_env (out, outlen);
    if (er < 0)
      return -1;
    if (er > 0)
      return 1;
  }

  if (bash_env_baked_data == 0 || bash_env_baked_size == 0)
    return 0;
  raw = bash_env_baked_data ();
  rawlen = bash_env_baked_size ();
  if (raw == 0 || rawlen < AST_ENV_HEADER_SIZE ||
      memcmp (raw, AST_ENV_MAGIC, 8) != 0)
    return -1;
  ver = get_u32 (raw + 8);
  flags = get_u32 (raw + 12);
  plen = get_u64 (raw + 16);
  elen = get_u64 (raw + 24);
  crc = get_u32 (raw + 44);
  key_len = get_u32 (raw + 112);
  if (ver != AST_ENV_VERSION || flags != 0 || plen != elen ||
      plen > (uint64_t)((size_t)-1) ||
      (uint64_t)AST_ENV_HEADER_SIZE + elen != (uint64_t)rawlen ||
      key_len < AST_KEY_MIN_LEN || key_len > AST_KEY_MAX_LEN)
    return -1;
  len = (size_t)plen;
  if (len == 0)
    return 0;

  memcpy (nonce, raw + 32, 12);
  memcpy (scrambled, raw + 48, AST_KEY_MAX_LEN);
  unscramble_key (scrambled, key_len, nonce, material);
  sha256_master_key (material, key_len, nonce, key);
  memset (material, 0, sizeof (material));
  memset (scrambled, 0, sizeof (scrambled));

  plain = (unsigned char *)malloc (len + 1);
  if (plain == 0)
    {
      memset (key, 0, sizeof (key));
      return -1;
    }
  memcpy (plain, raw + AST_ENV_HEADER_SIZE, len);
  chacha20_xor (plain, len, key, nonce);
  memset (key, 0, sizeof (key));
  if (crc32_buf (plain, len) != crc)
    {
      memset (plain, 0, len);
      free (plain);
      return -1;
    }
  plain[len] = '\0';
  *out = (char *)plain;
  *outlen = len;
  return 1;
}

static int
collect_commands_from_current_input (COMMAND ***out, size_t *out_count)
{
  COMMAND **cmds;
  size_t n, cap, i;
  int r, status;

  cmds = (COMMAND **)NULL;
  n = cap = 0;
  status = 0;
  *out = (COMMAND **)NULL;
  *out_count = 0;

  while (EOF_Reached == 0)
    {
      global_command = (COMMAND *)NULL;
      r = read_command ();
      if (r != 0)
	{
	  status = 2;
	  break;
	}
      if (global_command == 0)
	continue;
      if (n == cap)
	{
	  size_t ncap;
	  COMMAND **cp;

	  ncap = cap ? cap * 2 : 16;
	  cp = (COMMAND **)realloc (cmds, ncap * sizeof (COMMAND *));
	  if (cp == 0)
	    {
	      dispose_command (global_command);
	      global_command = (COMMAND *)NULL;
	      status = 1;
	      break;
	    }
	  cmds = cp;
	  cap = ncap;
	}
      cmds[n++] = global_command;
      global_command = (COMMAND *)NULL;
    }

  if (global_command)
    {
      dispose_command (global_command);
      global_command = (COMMAND *)NULL;
    }
  if (status != 0)
    {
      for (i = 0; i < n; i++)
	dispose_command (cmds[i]);
      free (cmds);
      return status;
    }
  *out = cmds;
  *out_count = n;
  return 0;
}

static int
parse_baked_bash_env (COMMAND ***out, size_t *out_count)
{
  char *text;
  size_t len;
  int r, saved_eof, saved_line, saved_line_base;

  *out = (COMMAND **)NULL;
  *out_count = 0;
  text = (char *)NULL;
  len = 0;
  r = load_baked_bash_env (&text, &len);
  if (r < 0)
    {
      fprintf (stderr, "bash: invalid embedded BASH_ENV payload\n");
      return 1;
    }
  if (r == 0)
    return 0;

  saved_eof = EOF_Reached;
  saved_line = line_number;
  saved_line_base = line_number_base;
  reset_parser ();
  reset_readahead_token ();
  clear_shell_input_line ();
  EOF_Reached = 0;
  line_number = 0;
  line_number_base = 0;
  with_input_from_string (text, "BASH_ENV");
  r = collect_commands_from_current_input (out, out_count);
  memset (text, 0, len);
  free (text);
  bash_input.location.string = (char *)NULL;
  initialize_bash_input ();
  EOF_Reached = saved_eof;
  line_number = saved_line;
  line_number_base = saved_line_base;
  return r;
}

static int
build_payload_buffer (AST_BUF *out, unsigned char nonce[12],
		      unsigned char scrambled_key[AST_KEY_MAX_LEN],
		      uint32_t *key_len_out,
		      uint32_t *dir_len_out, uint32_t *dir_crc_out)
{
  COMMAND **cmds, **prelude_cmds;
  size_t ncmds, prelude_n, cap, i;
  int parse_status, r;
  unsigned char key[32], chunk_key[32], dirkey[32];
  unsigned char material[AST_KEY_MAX_LEN];
  uint32_t key_len;
  unsigned char rnd;
  AST_SER ser;
  AST_BUF *chunks;
  AST_BUF dir, payload;
  uint32_t *chunk_len, *chunk_crc;
  uint32_t dir_len, dir_crc;
  uint64_t off;

  cmds = (COMMAND **)NULL;
  prelude_cmds = (COMMAND **)NULL;
  ncmds = prelude_n = cap = 0;
  parse_status = 0;

  /* Parse the target script from the current input stream first. */
  parse_status = collect_commands_from_current_input (&cmds, &ncmds);
  if (parse_status != 0)
    return parse_status;

  /* Parse the baked BASH_ENV.sh prelude and prepend its top-level commands.
     At runtime they execute in the same shell before the script commands. */
  r = parse_baked_bash_env (&prelude_cmds, &prelude_n);
  if (r != 0)
    {
      for (i = 0; i < ncmds; i++)
	dispose_command (cmds[i]);
      free (cmds);
      return r;
    }
  if (prelude_n > 0)
    {
      size_t total;
      COMMAND **all;

      total = prelude_n + ncmds;
      if (total < prelude_n || total > ((size_t)-1) / sizeof (COMMAND *))
	{
	  for (i = 0; i < prelude_n; i++)
	    dispose_command (prelude_cmds[i]);
	  for (i = 0; i < ncmds; i++)
	    dispose_command (cmds[i]);
	  free (prelude_cmds);
	  free (cmds);
	  return 1;
	}
      all = (COMMAND **)malloc (total * sizeof (COMMAND *));
      if (all == 0)
	{
	  for (i = 0; i < prelude_n; i++)
	    dispose_command (prelude_cmds[i]);
	  for (i = 0; i < ncmds; i++)
	    dispose_command (cmds[i]);
	  free (prelude_cmds);
	  free (cmds);
	  return 1;
	}
      for (i = 0; i < prelude_n; i++)
	all[i] = prelude_cmds[i];
      for (i = 0; i < ncmds; i++)
	all[prelude_n + i] = cmds[i];
      free (prelude_cmds);
      free (cmds);
      prelude_cmds = (COMMAND **)NULL;
      cmds = all;
      ncmds = total;
    }
  else
    {
      free (prelude_cmds);
      prelude_cmds = (COMMAND **)NULL;
    }

  if (ncmds > (0xffffffffu - 12) / 12)
    {
      fprintf (stderr, "bash: script has too many top-level commands\n");
      for (i = 0; i < ncmds; i++)
	dispose_command (cmds[i]);
      free (cmds);
      return 1;
    }

  memset (&dir, 0, sizeof (dir));
  memset (&payload, 0, sizeof (payload));
  chunks = ncmds ? (AST_BUF *)calloc (ncmds, sizeof (AST_BUF)) : (AST_BUF *)NULL;
  chunk_len = ncmds ? (uint32_t *)calloc (ncmds, sizeof (uint32_t)) : (uint32_t *)NULL;
  chunk_crc = ncmds ? (uint32_t *)calloc (ncmds, sizeof (uint32_t)) : (uint32_t *)NULL;
  if (ncmds && (chunks == NULL || chunk_len == NULL || chunk_crc == NULL))
    {
      parse_status = 1;
      goto done;
    }

  random_bytes (nonce, 12);
  random_bytes (&rnd, 1);
  key_len = AST_KEY_RANDOM_MIN +
	    ((uint32_t)rnd % (AST_KEY_RANDOM_MAX - AST_KEY_RANDOM_MIN + 1));
  memset (material, 0, sizeof (material));
  random_bytes (material, key_len);
  sha256_master_key (material, key_len, nonce, key);
  scramble_key (material, key_len, nonce, scrambled_key);
  memset (material, 0, sizeof (material));

  for (i = 0; i < ncmds; i++)
    {
      memset (&ser, 0, sizeof (ser));
      derive_subkey (key, nonce, (uint32_t)i + 1, chunk_key);
      memcpy (ser.key, chunk_key, 32);
      memcpy (ser.nonce, nonce, 12);
      ser.str_seq = 0;
      if (!ser_command_ptr (&ser, cmds[i]) || ser.errors ||
	  ser.buf.len > 0xffffffffu)
	{
	  if (ser.buf.data)
	    {
	      memset (ser.buf.data, 0, ser.buf.len);
	      free (ser.buf.data);
	    }
	  memset (chunk_key, 0, sizeof (chunk_key));
	  parse_status = 1;
	  break;
	}
      chunk_len[i] = (uint32_t)ser.buf.len;
      chunk_crc[i] = crc32_buf (ser.buf.data, ser.buf.len);
      chacha20_xor (ser.buf.data, ser.buf.len, chunk_key, nonce);
      chunks[i] = ser.buf;
      memset (chunk_key, 0, sizeof (chunk_key));
    }

  if (parse_status == 0)
    {
      dir_len = 12 + (uint32_t)ncmds * 12;
      if (!buf_bytes (&dir, AST_DIR_MAGIC, 4) ||
	  !buf_u32 (&dir, AST_DIR_VERSION) ||
	  !buf_u32 (&dir, (uint32_t)ncmds))
	parse_status = 1;
      off = dir_len;
      for (i = 0; parse_status == 0 && i < ncmds; i++)
	{
	  if (off + chunk_len[i] > 0xffffffffu ||
	      !buf_u32 (&dir, (uint32_t)off) ||
	      !buf_u32 (&dir, chunk_len[i]) ||
	      !buf_u32 (&dir, chunk_crc[i]))
	    parse_status = 1;
	  else
	    off += chunk_len[i];
	}
    }

  if (parse_status == 0)
    {
      dir_crc = crc32_buf (dir.data, dir.len);
      derive_subkey (key, nonce, 0, dirkey);
      chacha20_xor (dir.data, dir.len, dirkey, nonce);
      memset (dirkey, 0, sizeof (dirkey));
      if (!buf_bytes (&payload, dir.data, dir.len))
	parse_status = 1;
      for (i = 0; parse_status == 0 && i < ncmds; i++)
	if (!buf_bytes (&payload, chunks[i].data, chunks[i].len))
	  parse_status = 1;
    }

done:
  for (i = 0; i < ncmds; i++)
    dispose_command (cmds[i]);
  free (cmds);
  if (chunks)
    {
      for (i = 0; i < ncmds; i++)
	{
	  if (chunks[i].data)
	    {
	      memset (chunks[i].data, 0, chunks[i].len);
	      free (chunks[i].data);
	    }
	}
      free (chunks);
    }
  free (chunk_len);
  free (chunk_crc);
  memset (key, 0, sizeof (key));
  memset (chunk_key, 0, sizeof (chunk_key));
  memset (dirkey, 0, sizeof (dirkey));
  memset (material, 0, sizeof (material));
  if (dir.data)
    {
      memset (dir.data, 0, dir.len);
      free (dir.data);
    }
  if (parse_status != 0)
    {
      if (payload.data)
	{
	  memset (payload.data, 0, payload.len);
	  free (payload.data);
	}
      fprintf (stderr, "bash: cannot serialize script AST\n");
      return 1;
    }

  *out = payload;
  *key_len_out = key_len;
  *dir_len_out = dir_len;
  *dir_crc_out = dir_crc;
  return 0;
}

int
ast_pack_script (const char *out_path, const char *self_name)
{
  AST_BUF payload;
  unsigned char nonce[12], scrambled_key[AST_KEY_MAX_LEN];
  unsigned char trailer[AST_PACK_TRAILER_SIZE];
  uint32_t key_len, dir_len, dir_crc;
  uint64_t base_size;
  int st, in_fd, out_fd;
  struct stat st_in, st_out;

  if (out_path == 0 || *out_path == '\0')
    {
      fprintf (stderr, "bash: empty packer output path\n");
      return 1;
    }

  memset (&payload, 0, sizeof (payload));
  st = build_payload_buffer (&payload, nonce, scrambled_key, &key_len,
			     &dir_len, &dir_crc);
  if (st != 0)
    return st;

  /* Open base executable first, so we can detect an attempt to overwrite it. */
  in_fd = open_self (self_name);
  if (in_fd < 0)
    {
      fprintf (stderr, "bash: cannot open self executable: %s\n", strerror (errno));
      free (payload.data);
      return 1;
    }
  if (fstat (in_fd, &st_in) != 0 || !S_ISREG (st_in.st_mode))
    {
      fprintf (stderr, "bash: cannot stat self executable\n");
      close (in_fd);
      free (payload.data);
      return 1;
    }
  if (stat (out_path, &st_out) == 0 &&
      st_out.st_dev == st_in.st_dev && st_out.st_ino == st_in.st_ino)
    {
      fprintf (stderr, "bash: refusing to overwrite the running bash binary\n");
      close (in_fd);
      free (payload.data);
      return 1;
    }

  base_size = (uint64_t)st_in.st_size;
  memset (trailer, 0, sizeof (trailer));
  memcpy (trailer, AST_PACK_MAGIC, 8);
  put_u32 (trailer + 8, AST_PACK_VERSION);
  put_u32 (trailer + 12, 0);
  put_u64 (trailer + 16, base_size);
  put_u64 (trailer + 24, (uint64_t)payload.len);
  memcpy (trailer + 32, nonce, 12);
  put_u32 (trailer + 44, dir_len);
  memcpy (trailer + 48, scrambled_key, AST_KEY_MAX_LEN);
  put_u32 (trailer + 112, dir_crc);
  put_u32 (trailer + 116, key_len);

  out_fd = open (out_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (out_fd < 0)
    {
      fprintf (stderr, "bash: cannot create %s: %s\n", out_path, strerror (errno));
      close (in_fd);
      free (payload.data);
      return 1;
    }

  if (!copy_fd (in_fd, out_fd) ||
      !wipe_baked_env_in_output (out_fd, in_fd) ||
      !write_all (out_fd, payload.data, payload.len) ||
      !write_all (out_fd, trailer, sizeof (trailer)))
    {
      fprintf (stderr, "bash: cannot write %s: %s\n", out_path, strerror (errno));
      close (in_fd);
      close (out_fd);
      unlink (out_path);
      free (payload.data);
      return 1;
    }

  fchmod (out_fd, st_in.st_mode & 0777);
  close (in_fd);
  close (out_fd);
  free (payload.data);
  return 0;
}

static int
build_burn_blob (AST_BUF *blob)
{
  AST_BUF payload;
  unsigned char nonce[12], scrambled_key[AST_KEY_MAX_LEN];
  unsigned char hdr[AST_BURN_HEADER_SIZE];
  uint32_t key_len, dir_len, dir_crc;
  int st;

  memset (blob, 0, sizeof (*blob));
  memset (&payload, 0, sizeof (payload));
  st = build_payload_buffer (&payload, nonce, scrambled_key, &key_len,
			     &dir_len, &dir_crc);
  if (st != 0)
    return st;

  memset (hdr, 0, sizeof (hdr));
  memcpy (hdr, AST_BURN_MAGIC, 8);
  put_u32 (hdr + 8, AST_BURN_VERSION);
  put_u32 (hdr + 12, 0);
  put_u64 (hdr + 16, AST_BURN_HEADER_SIZE);
  put_u64 (hdr + 24, (uint64_t)payload.len);
  memcpy (hdr + 32, nonce, 12);
  put_u32 (hdr + 44, dir_len);
  memcpy (hdr + 48, scrambled_key, AST_KEY_MAX_LEN);
  put_u32 (hdr + 112, dir_crc);
  put_u32 (hdr + 116, key_len);

  if (!buf_bytes (blob, hdr, sizeof (hdr)) ||
      !buf_bytes (blob, payload.data, payload.len))
    {
      if (blob->data)
	{
	  memset (blob->data, 0, blob->len);
	  free (blob->data);
	  blob->data = (unsigned char *)NULL;
	  blob->len = blob->cap = 0;
	}
      free (payload.data);
      return 1;
    }
  free (payload.data);
  return 0;
}

int
ast_pack_blob_script (const char *out_path, const char *self_name)
{
  AST_BUF blob;
  int st, out_fd;

  (void)self_name;
  if (out_path == 0 || *out_path == '\0')
    {
      fprintf (stderr, "bash: empty packer output path\n");
      return 1;
    }

  st = build_burn_blob (&blob);
  if (st != 0)
    return st;

  out_fd = open (out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (out_fd < 0)
    {
      fprintf (stderr, "bash: cannot create %s: %s\n", out_path, strerror (errno));
      free (blob.data);
      return 1;
    }
  if (!write_all (out_fd, blob.data, blob.len))
    {
      fprintf (stderr, "bash: cannot write %s: %s\n", out_path, strerror (errno));
      close (out_fd);
      unlink (out_path);
      free (blob.data);
      return 1;
    }
  close (out_fd);
  free (blob.data);
  return 0;
}

int
ast_pack_standalone_script (const char *out_path, const char *script_path,
			    const char *self_name)
{
  AST_BUF blob;
  int in_fd, out_fd, st, slot, null_slot, i, secidx;
  struct stat st_in, st_out, st_script;
  unsigned char eh[64];
  unsigned char *ph, *newph, *sh, *newsh;
  unsigned char zeros[4096];
  uint64_t phoff, max_end, page, new_off, new_vaddr;
  uint64_t shoff, old_note_off, old_note_addr;
  uint16_t phentsize, phnum, shentsize, shnum;
  size_t phbytes, shbytes;
  long ps;

  in_fd = out_fd = -1;
  ph = newph = sh = newsh = (unsigned char *)NULL;
  old_note_off = old_note_addr = 0;
  memset (&blob, 0, sizeof (blob));

  if (out_path == 0 || *out_path == '\0')
    return 1;
  st = build_burn_blob (&blob);
  if (st != 0)
    return st;

  in_fd = open_self (self_name);
  if (in_fd < 0)
    {
      fprintf (stderr, "bash: cannot open self executable: %s\n", strerror (errno));
      goto bad;
    }
  if (fstat (in_fd, &st_in) != 0 || !S_ISREG (st_in.st_mode))
    {
      fprintf (stderr, "bash: cannot stat self executable\n");
      goto bad;
    }
  if (stat (out_path, &st_out) == 0)
    {
      if (st_out.st_dev == st_in.st_dev && st_out.st_ino == st_in.st_ino)
	{
	  fprintf (stderr, "bash: refusing to overwrite the running packer\n");
	  goto bad;
	}
      if (script_path && stat (script_path, &st_script) == 0 &&
	  st_out.st_dev == st_script.st_dev && st_out.st_ino == st_script.st_ino)
	{
	  fprintf (stderr, "bash: refusing to overwrite the input script\n");
	  goto bad;
	}
    }
  if (!read_full_at (in_fd, eh, sizeof (eh), 0))
    goto bad_elf;
  if (memcmp (eh, "\177ELF", 4) != 0 || eh[4] != 2 || eh[5] != 1)
    {
      fprintf (stderr, "bash: only ELF64 little-endian executables are supported\n");
      goto bad;
    }
  phoff = get_u64 (eh + 32);
  phentsize = get_u16 (eh + 54);
  phnum = get_u16 (eh + 56);
  if (phentsize != 56 || phnum == 0 || phnum > 1024)
    goto bad_elf;
  phbytes = (size_t)phnum * phentsize;
  ph = (unsigned char *)malloc (phbytes);
  if (ph == 0 || !read_full_at (in_fd, ph, phbytes, (off_t)phoff))
    goto bad_elf;

  slot = -1;
  null_slot = -1;
  max_end = 0;
  for (i = 0; i < phnum; i++)
    {
      unsigned char *p = ph + (size_t)i * phentsize;
      uint32_t type = get_u32 (p);
      if (type == PT_LOAD)
	{
	  uint64_t v = get_u64 (p + 16);
	  uint64_t m = get_u64 (p + 40);
	  if (v + m > max_end)
	    max_end = v + m;
	}
      else if (type == PT_NOTE)
	{
	  slot = i;
	  old_note_off = get_u64 (p + 8);
	  old_note_addr = get_u64 (p + 16);
	}
      else if (type == PT_NULL && null_slot < 0)
	null_slot = i;
    }
  if (slot < 0)
    slot = null_slot;
  if (slot < 0)
    {
      fprintf (stderr, "bash: no spare program header slot for payload\n");
      goto bad;
    }

  shoff = get_u64 (eh + 40);
  shentsize = get_u16 (eh + 58);
  shnum = get_u16 (eh + 60);
  secidx = -1;
  if (shoff != 0 && shentsize == 64 && shnum > 0 && shnum <= 4096)
    {
      shbytes = (size_t)shnum * 64;
      sh = (unsigned char *)malloc (shbytes);
      if (sh == 0 || !read_full_at (in_fd, sh, shbytes, (off_t)shoff))
	goto bad_elf;
      for (i = 0; i < shnum; i++)
	{
	  unsigned char *sp = sh + (size_t)i * 64;
	  if (get_u32 (sp + 4) == SHT_NOTE &&
	      get_u64 (sp + 24) == old_note_off &&
	      get_u64 (sp + 16) == old_note_addr)
	    {
	      secidx = i;
	      break;
	    }
	}
    }
  if (secidx < 0)
    {
      fprintf (stderr, "bash: no matching ELF section for payload segment\n");
      goto bad;
    }

  ps = sysconf (_SC_PAGESIZE);
  if (ps <= 0 || ps > (1 << 20))
    ps = 4096;
  page = (uint64_t)ps;
  new_vaddr = (max_end + page - 1) & ~(page - 1);
  new_off = ((uint64_t)st_in.st_size + page - 1) & ~(page - 1);

  newph = (unsigned char *)calloc (1, 56);
  if (newph == 0)
    goto bad;
  put_u32 (newph + 0, PT_LOAD);
  put_u32 (newph + 4, PF_R);
  put_u64 (newph + 8, new_off);
  put_u64 (newph + 16, new_vaddr);
  put_u64 (newph + 24, new_vaddr);
  put_u64 (newph + 32, (uint64_t)blob.len);
  put_u64 (newph + 40, (uint64_t)blob.len);
  put_u64 (newph + 48, page);

  newsh = (unsigned char *)calloc (1, 64);
  if (newsh == 0)
    goto bad;
  memcpy (newsh, sh + (size_t)secidx * 64, 64);
  put_u32 (newsh + 4, SHT_PROGBITS);
  put_u64 (newsh + 8, SHF_ALLOC);
  put_u64 (newsh + 16, new_vaddr);
  put_u64 (newsh + 24, new_off);
  put_u64 (newsh + 32, (uint64_t)blob.len);
  put_u32 (newsh + 40, 0);
  put_u32 (newsh + 44, 0);
  put_u64 (newsh + 48, page);
  put_u64 (newsh + 56, 0);

  out_fd = open (out_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (out_fd < 0)
    {
      fprintf (stderr, "bash: cannot create %s: %s\n", out_path, strerror (errno));
      goto bad;
    }
  if (!copy_fd (in_fd, out_fd))
    goto bad_write;
  if (!wipe_baked_env_in_output (out_fd, in_fd))
    {
      fprintf (stderr, "bash: cannot protect embedded BASH_ENV data\n");
      goto bad_write;
    }

  memset (zeros, 0, sizeof (zeros));
  {
    uint64_t rem = new_off - (uint64_t)st_in.st_size;
    while (rem > 0)
      {
	size_t chunk = rem > sizeof (zeros) ? sizeof (zeros) : (size_t)rem;
	if (!write_all (out_fd, zeros, chunk))
	  goto bad_write;
	rem -= chunk;
      }
  }
  if (!write_all (out_fd, blob.data, blob.len))
    goto bad_write;
  if (pwrite (out_fd, newph, 56,
	      (off_t)(phoff + (uint64_t)slot * phentsize)) != 56)
    goto bad_write;
  if (pwrite (out_fd, newsh, 64,
	      (off_t)(shoff + (uint64_t)secidx * 64)) != 64)
    goto bad_write;

  fchmod (out_fd, st_in.st_mode & 0777);
  close (in_fd);
  close (out_fd);
  free (ph);
  free (newph);
  free (sh);
  free (newsh);
  free (blob.data);
  return 0;

bad_write:
  fprintf (stderr, "bash: cannot write %s: %s\n", out_path, strerror (errno));
  if (out_fd >= 0)
    close (out_fd);
  out_fd = -1;
  unlink (out_path);
  goto bad;

bad_elf:
  fprintf (stderr, "bash: cannot read self ELF program headers\n");
bad:
  if (in_fd >= 0)
    close (in_fd);
  if (out_fd >= 0)
    close (out_fd);
  free (ph);
  free (newph);
  free (sh);
  free (newsh);
  if (blob.data)
    {
      memset (blob.data, 0, blob.len);
      free (blob.data);
    }
  return 1;
}
