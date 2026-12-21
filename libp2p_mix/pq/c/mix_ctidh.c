/*
 * Byte-oriented entry points to highctidh for libp2p_mix (not part of
 * upstream; see README.md). Built once per field size with -DBITS=... and the
 * same NAMESPACEBITS/NAMESPACEGENERIC defines as the rest of the library.
 *
 * Public keys cross this boundary as little-endian byte strings (the limbs of
 * the Montgomery-form coefficient A, as upstream's public_key_to_bytes writes
 * them); private keys as primes_num signed bytes (the exponent vector).
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "csidh.h"
#include "primes.h"

#define MIX_CTIDH_PK_BYTES (BITS == 512 ? 64 : (BITS / 8))

_Static_assert(sizeof(public_key) == MIX_CTIDH_PK_BYTES, "unexpected public key size");
_Static_assert(sizeof(private_key) == primes_num, "unexpected private key size");

static void mix_wipe(void *p, size_t n)
{
  volatile unsigned char *v = (volatile unsigned char *) p;
  while (n--) *v++ = 0;
}

static void mix_load(public_key *pk, const uint8_t *in)
{
  /* through an aligned buffer: public_key_from_bytes reads 64-bit words */
  uint64_t buf[sizeof(public_key) / 8];
  memcpy(buf, in, sizeof buf);
  public_key_from_bytes(pk, (const char *) buf);
}

static void mix_store(uint8_t *out, const public_key *pk)
{
  uint64_t buf[sizeof(public_key) / 8];
  public_key_to_bytes((char *) buf, pk);
  memcpy(out, buf, sizeof buf);
  mix_wipe(buf, sizeof buf);
}

size_t mix_ctidh_public_key_bytes(void) { return sizeof(public_key); }
size_t mix_ctidh_private_key_bytes(void) { return sizeof(private_key); }
int mix_ctidh_bits(void) { return BITS; }
int mix_ctidh_portable(void) { return HIGHCTIDH_PORTABLE; }

/* Sample a private key, taking all randomness from rng(out, len, ctx). */
void mix_ctidh_keygen(uint8_t *sk, uintptr_t ctx, ctidh_fillrandom *rng)
{
  private_key priv;
  csidh_private_withrng(&priv, ctx, rng);
  memcpy(sk, &priv, sizeof priv);
  mix_wipe(&priv, sizeof priv);
}

/* 1 if pk encodes a supersingular curve over F_p (a valid element), else 0. */
int mix_ctidh_validate(const uint8_t *pk)
{
  public_key in;
  mix_load(&in, pk);
  return validate(&in) ? 1 : 0;
}

/*
 * out = [sk] * in, WITHOUT validating `in`. `in` must have passed
 * mix_ctidh_validate, or be the output of an earlier action on such a value.
 * in == NULL means the base curve (so this derives the public key of sk).
 */
void mix_ctidh_action(uint8_t *out, const uint8_t *in, const uint8_t *sk)
{
  public_key pin, pout;
  private_key priv;
  if (in) mix_load(&pin, in); else pin = base;
  memcpy(&priv, sk, sizeof priv);
  action(&pout, &pin, &priv);
  mix_store(out, &pout);
  mix_wipe(&priv, sizeof priv);
  mix_wipe(&pout, sizeof pout);
  mix_wipe(&pin, sizeof pin);
}
