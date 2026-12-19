use v5.24;
use warnings;
use experimental 'signatures';
use Test::More;
use Crypt::MLDSA;

my $set = 'ML-DSA-44';
my $seed = "\xe9" x 32;
utf8::upgrade($seed);
my $sk = Crypt::MLDSA::PrivateKey->from_seed($set, $seed);
is $sk->export_seed, "\xe9" x 32;
ok utf8::is_utf8($seed);
my $pk = $sk->public_key;

my $file = __FILE__;
for my $case (
    [ref $sk, 'generate', 1, 1],
    [ref $sk, 'from_seed', 2, 2],
    [ref $pk, 'from_raw', 2, 2],
    [$sk, 'sign', 1, 2],
    [$pk, 'verify', 2, 3],
) {
    my ($obj, $method, $min, $max) = @$case;
    for my $n ($min - 1, $max + 1) {
        eval { $obj->$method(('') x $n) };
        like $@, qr/Usage: .*::$method\(.*\) at \Q$file\E line /, "$method rejects $n arguments";
    }
}

for my $case (['Crypt::MLDSA', 'backend_info'], [$sk, 'public_key'],
              [$sk, 'export_seed'], [$pk, 'export_raw'],
              [$sk, 'parameter_set'], [$pk, 'parameter_set']) {
    my ($obj, $method) = @$case;
    eval { $obj->$method('extra') };
    ok $@, "$method rejects extra arguments";
}

eval { $sk->sign(bless({}, '0')) };
like $@, qr/Expected a byte string at \Q$file\E line /, 'false class name';
eval { $sk->sign('', 'x' x 256) };
like $@, qr/Context exceeds/, 'oversized signing context';
eval { $pk->verify('', '', 'x' x 256) };
like $@, qr/Context exceeds/, 'oversized context even with a short signature';

{
    local $Carp::Verbose = 1;
    my $secret = 'test' x 8;
    eval { Crypt::MLDSA::PrivateKey->from_seed($set, $secret, 'extra') };
    like $@, qr/Usage:/, 'invalid seed import';
    unlike $@, qr/\Q$secret\E/, 'seed absent from diagnostic';
}

for my $bad (undef, *STDOUT, [], {}, \'', "\x{100}") {
    eval { Crypt::MLDSA::PrivateKey->from_seed($set, $bad) };
    ok $@, 'bad seed';
    eval { Crypt::MLDSA::PublicKey->from_raw($set, $bad) };
    ok $@, 'bad public key';
    eval { $sk->sign($bad) };
    ok $@, 'bad message';
    eval { $pk->verify($bad, '') };
    ok $@, 'bad signature';
    eval { $sk->sign('', $bad) };
    ok $@, 'bad context';
    eval { $pk->verify('', '', $bad) };
    ok $@, 'bad verification context';
}
for ('', 'a' x 31, 'a' x 33) {
    eval { Crypt::MLDSA::PrivateKey->from_seed($set, $_) };
    like $@, qr/seed length/;
}
for ('', '65', "ML-DSA-44\0", 'ML-DSA-45') {
    eval { Crypt::MLDSA::PrivateKey->generate($_) };
    like $@, qr/parameter set/;
}
my $number = 1234;
my $fake = bless \$number, ref $sk;
for ($fake, $pk) {
    eval { Crypt::MLDSA::PrivateKey::export_seed($_) };
    like $@, qr/Invalid/;
}
eval { Crypt::MLDSA::PrivateKey::public_key($pk) };
like $@, qr/Invalid/, 'public_key requires a private key';
eval { Crypt::MLDSA::PublicKey::export_raw($sk) };
like $@, qr/Invalid/, 'export_raw requires a public key';

for my $failure (
    sub { die 'provider failure' },
    sub { undef },
    sub { [] },
    sub { 'x' x 31 },
    sub { 'x' x 33 },
    sub { my $s = 'x' x 32; utf8::upgrade($s); $s },
) {
    no warnings 'redefine';
    local *Crypt::SysRandom::random_bytes = $failure;
    eval { Crypt::MLDSA::PrivateKey->generate($set) };
    like $@, qr/provider failure|Crypt::SysRandom failed/, 'generation failed';
    eval { $sk->sign('') };
    like $@, qr/provider failure|Crypt::SysRandom failed/, 'signing failed';
}

{
    no warnings 'redefine';
    my $calls = 0;
    local *Crypt::SysRandom::random_bytes = sub ($count) {
        die 'Unexpected byte count' unless $count == 32;
        ++$calls;
        return "\0" x $count;
    };
    my $key = Crypt::MLDSA::PrivateKey->generate($set);
    is $key->export_seed, "\0" x 32;
    my $upgraded = "\xff";
    utf8::upgrade($upgraded);
    is $key->sign($upgraded), $key->sign("\xff", '');
    ok utf8::is_utf8($upgraded);
    is $calls, 3, 'one fresh request per generation or signature';
}

{
    package Fetch;
    sub TIESCALAR ($class, $code) { bless $code, $class }
    sub FETCH ($self) { $self->() }
}

my $message = 'before';
tie my $ctx, 'Fetch', sub { $message = 'after'; '' };
my $sig = $sk->sign($message, $ctx);
is $message, 'after';
ok $pk->verify($sig, 'before');

my $original = $sig;
tie my $mutate, 'Fetch', sub { $sig = ''; 'before' };
ok $pk->verify($sig, $mutate), 'signature snapshot survives FETCH';
is $sig, '';
$sig = $original;

{
    my %args;
    tie my $set_arg, 'Fetch', sub { %args = (); $set };
    tie my $sig_arg, 'Fetch', sub { %args = (); $sig };
    tie my $msg_arg, 'Fetch', sub { %args = (); 'before' };

    $args{seed} = 's' x 32;
    my $key = Crypt::MLDSA::PrivateKey->from_seed($set_arg, $args{seed});
    is $key->export_seed, 's' x 32, 'seed survives FETCH';
    $args{raw} = $pk->export_raw;
    my $public = Crypt::MLDSA::PublicKey->from_raw($set_arg, $args{raw});
    is $public->export_raw, $pk->export_raw, 'public key bytes survive FETCH';
    $args{msg} = 'before';
    ok $pk->verify($sig_arg, $args{msg}), 'message survives FETCH';
    $args{ctx} = 'context';
    ok $pk->verify($sk->sign($msg_arg, $args{ctx}), 'before', 'context'), 'context survives FETCH';
}

{
    tie my $private, 'Fetch', sub { $sk };
    tie my $public, 'Fetch', sub { $pk };
    is Crypt::MLDSA::PrivateKey::export_seed($private), $seed, 'tied private key';
    is Crypt::MLDSA::PrivateKey::public_key($private)->export_raw, $pk->export_raw, 'tied key derivation';
    is Crypt::MLDSA::PublicKey::export_raw($public), $pk->export_raw, 'tied public key';
    ok $public->verify($private->sign('tied'), 'tied'), 'tied signing and verification';
}

my $current = $sk;
tie my $drop, 'Fetch', sub { undef $current; 'before' };
ok $pk->verify($current->sign($drop), 'before'), 'key reference survives FETCH';

{
    no warnings 'redefine';
    my $victim = Crypt::MLDSA::PrivateKey->from_seed($set, $seed);
    local *Crypt::SysRandom::random_bytes = sub {
        $victim->DESTROY;
        return 'r' x 32;
    };
    eval { $victim->sign('payload') };
    like $@, qr/destroyed/, 'key rechecked after RNG callback';
}

{
    no warnings 'redefine';
    my $rnd = 'r' x 32;
    my $payload = 'signed';
    local *Crypt::SysRandom::random_bytes = sub {
        die 'Unexpected list context' if wantarray;
        $payload = 'changed';
        my @stack = (1 .. 10_000);
        die 'Nested verification failed' unless $pk->verify($sig, 'before');
        return $rnd;
    };
    my $result = $sk->sign($payload);
    ok $pk->verify($result, 'signed'), 'reentrant RNG preserves message';
    ok $rnd eq 'r' x 32, 'native cleanup preserves provider-owned bytes';
}

tie my $destroy_public, 'Fetch', sub { $pk->DESTROY; '' };
my $second = $sk->public_key;
eval { $pk->verify('', $destroy_public) };
like $@, qr/destroyed/, 'validate key even for short signatures';
$pk = $second;

my $alias = $sk;
tie my $killer, 'Fetch', sub { $sk->DESTROY; '' };
eval { $sk->sign($killer) };
like $@, qr/destroyed/;
$sk->DESTROY;
eval { $alias->export_seed };
like $@, qr/destroyed/;
ok $pk->verify($sig, 'before');
done_testing;
