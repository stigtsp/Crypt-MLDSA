#define PERL_NO_GET_CONTEXT
#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"
#include "perl_mldsa_adapter.h"

#define PRIVATE_KEY "Crypt::MLDSA::PrivateKey"
#define PUBLIC_KEY  "Crypt::MLDSA::PublicKey"

#ifdef MULTIPLICITY
#define CURRENT_INTERPRETER aTHX
#else
#define CURRENT_INTERPRETER NULL
#endif

typedef char fits_size_t[sizeof(STRLEN) <= sizeof(size_t) ? 1 : -1];

static SV *snapshot(pTHX_ SV *arg)
{
    SV *s = sv_mortalcopy(arg);
    if (!SvOK(s) || SvROK(s) || isGV_with_GP(s))
        croak("Expected a byte string");
    return s;
}

static pm_bytes octets(pTHX_ SV *arg)
{
    SV *s = snapshot(aTHX_ arg);
    STRLEN len;
    const char *data = SvPVbyte(s, len);
    return (pm_bytes){ (const uint8_t *)data, len };
}

static enum pm_set parameter(pTHX_ SV *arg)
{
    pm_bytes s = octets(aTHX_ arg);
    if (memEQs(s.data, s.len, "ML-DSA-44")) return PM_44;
    if (memEQs(s.data, s.len, "ML-DSA-65")) return PM_65;
    if (memEQs(s.data, s.len, "ML-DSA-87")) return PM_87;
    croak("Unsupported parameter set");
}

static void wipe_scalar(pTHX_ void *ptr)
{
    SV *s = ptr;
    pm_wipe(SvPVX(s), SvCUR(s));
    SvREFCNT_dec(s);
}

static pm_bytes secret_bytes(pTHX_ SV *s)
{
    STRLEN len;
    /* Detach copy-on-write storage before scheduling the wipe. */
    const char *data = SvPVbyte_force(s, len);
    SAVEDESTRUCTOR_X(wipe_scalar, SvREFCNT_inc(s));
    return (pm_bytes){ (const uint8_t *)data, len };
}

static pm_bytes entropy(pTHX)
{
    dSP;
    PUSHMARK(SP);
    mXPUSHi(PM_SEED);
    PUTBACK;
    int count = call_pv("Crypt::SysRandom::random_bytes", G_SCALAR);
    SPAGAIN;
    SV *s = count == 1 ? POPs : NULL;
    PUTBACK;
    if (!s || !SvPOK(s) || SvROK(s) || SvMAGICAL(s) ||
        SvUTF8(s) || SvCUR(s) != PM_SEED)
        croak("Crypt::SysRandom failed to return 32 bytes");
    if (!SvTEMP(s) || SvREADONLY(s) || SvREFCNT(s) != 1)
        s = sv_mortalcopy(s);
    return secret_bytes(aTHX_ s);
}

typedef struct {
    PerlInterpreter *owner;
    pm_key *key;
} Handle;

static int release_key(pTHX_ SV *sv, MAGIC *mg)
{
    PERL_UNUSED_ARG(sv);
    Handle *h = (Handle *)mg->mg_ptr;
    if (!h) return 0;
    pm_key *key = h->key;
    h->key = NULL;
    if (h->owner == CURRENT_INTERPRETER) pm_free(key);
    return 0;
}

static const MGVTBL key_magic = { .svt_free = release_key };

static MAGIC *find_magic(pTHX_ SV *self)
{
    if (!SvROK(self) || !SvMAGICAL(SvRV(self))) return NULL;
    return mg_findext(SvRV(self), PERL_MAGIC_ext, &key_magic);
}

static pm_key *unwrap(pTHX_ SV *self, bool secret)
{
    MAGIC *mg = find_magic(aTHX_ self);
    Handle *h = mg ? (Handle *)mg->mg_ptr : NULL;
    if (!h || h->owner != CURRENT_INTERPRETER || !h->key ||
        !!pm_seed(h->key) != secret || !SvOBJECT(SvRV(self)) ||
        SvSTASH(SvRV(self)) != gv_stashpv(secret ? PRIVATE_KEY : PUBLIC_KEY, 0))
        croak("Invalid or destroyed ML-DSA key");
    return h->key;
}

static SV *construct(pTHX_ enum pm_set set, bool secret, pm_bytes input)
{
    if (input.len != (secret ? PM_SEED : pm_public_size(set)))
        croak("Invalid %s length", secret ? "seed" : "public key");

    HV *stash = gv_stashpv(secret ? PRIVATE_KEY : PUBLIC_KEY, GV_ADD);
    SV *inner = sv_newmortal();
    Handle empty = { CURRENT_INTERPRETER, NULL };
    MAGIC *mg = sv_magicext(inner, NULL, PERL_MAGIC_ext, &key_magic,
                            (const char *)&empty, sizeof(empty));
    Handle *h = (Handle *)mg->mg_ptr;
    int rc = pm_create(&h->key, set, secret, input);
    if (rc) croak("Key creation: %s", pm_error(rc));

    SV *self = sv_bless(newRV_inc(inner), stash);
    SvREADONLY_on(inner);
    return self;
}

MODULE = Crypt::MLDSA   PACKAGE = Crypt::MLDSA
PROTOTYPES: DISABLE

#ifdef PM_NATIVE

const char *
_implementation()
  CODE:
    RETVAL = pm_implementation();
  OUTPUT: RETVAL

#endif

MODULE = Crypt::MLDSA   PACKAGE = Crypt::MLDSA::_Key

TYPEMAP: <<END
enum pm_set   T_PARAMETER
pm_bytes      T_OCTETS

INPUT
T_PARAMETER
    $var = parameter(aTHX_ $arg)
T_OCTETS
    $var = octets(aTHX_ $arg)
END

void
DESTROY(SV *self)
  CODE:
    MAGIC *mg = find_magic(aTHX_ self);
    if (mg) release_key(aTHX_ SvRV(self), mg);

MODULE = Crypt::MLDSA   PACKAGE = Crypt::MLDSA::PrivateKey

SV *
_generate(enum pm_set set)
  CODE:
    ENTER;
    SAVETMPS;
    RETVAL = construct(aTHX_ set, TRUE, entropy(aTHX));
    FREETMPS;
    LEAVE;
  OUTPUT: RETVAL

SV *
_from_seed(enum pm_set set, SV *seed)
  CODE:
    ENTER;
    SV *input = snapshot(aTHX_ seed);
    RETVAL = construct(aTHX_ set, TRUE, secret_bytes(aTHX_ input));
    LEAVE;
  OUTPUT: RETVAL

SV *
export_seed(SV *self)
  CODE:
    pm_key *k = unwrap(aTHX_ self, TRUE);
    RETVAL = newSVpvn((const char *)pm_seed(k), PM_SEED);
  OUTPUT: RETVAL

SV *
public_key(SV *self)
  CODE:
    pm_key *k = unwrap(aTHX_ self, TRUE);
    enum pm_set set = pm_parameter(k);
    RETVAL = construct(aTHX_ set, FALSE, pm_public(k));
  OUTPUT: RETVAL

SV *
_sign(SV *self, pm_bytes message, pm_bytes context)
  CODE:
    if (context.len > 255) croak("Context exceeds 255 bytes");
    ENTER;
    SAVETMPS;
    pm_bytes rnd = entropy(aTHX);
    /* Unwrap last. Both tied inputs and the RNG can run Perl. */
    pm_key *k = unwrap(aTHX_ self, TRUE);
    size_t len = pm_signature_size(k);
    SV *sig = sv_2mortal(newSV(len));
    int rc = pm_sign(k, (uint8_t *)SvPVX(sig), len, message, context, rnd);
    if (rc) croak("Signing: %s", pm_error(rc));
    SvCUR_set(sig, len);
    SvPOK_only(sig);
    *SvEND(sig) = '\0';
    RETVAL = SvREFCNT_inc(sig);
    FREETMPS;
    LEAVE;
  OUTPUT: RETVAL

MODULE = Crypt::MLDSA   PACKAGE = Crypt::MLDSA::PublicKey

SV *
_from_raw(enum pm_set set, pm_bytes raw)
  CODE:
    RETVAL = construct(aTHX_ set, FALSE, raw);
  OUTPUT: RETVAL

SV *
export_raw(SV *self)
  CODE:
    pm_bytes raw = pm_public(unwrap(aTHX_ self, FALSE));
    RETVAL = newSVpvn((const char *)raw.data, raw.len);
  OUTPUT: RETVAL

bool
_verify(SV *self, pm_bytes signature, pm_bytes message, pm_bytes context)
  CODE:
    if (context.len > 255) croak("Context exceeds 255 bytes");
    pm_key *k = unwrap(aTHX_ self, FALSE);
    int valid;
    int rc = pm_verify(k, signature, message, context, &valid);
    if (rc) croak("Verification: %s", pm_error(rc));
    RETVAL = valid;
  OUTPUT: RETVAL
