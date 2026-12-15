use v5.24;
use warnings;
use experimental 'signatures';
use Test::More;
use Crypt::MLDSA;

my @set = (parameter_set => 'ML-DSA-44');
my $seed = "\xe9" x 32;
utf8::upgrade($seed);
my $sk = Crypt::MLDSA::PrivateKey->from_seed(@set, seed => $seed);
is $sk->export_seed, "\xe9" x 32;
ok utf8::is_utf8($seed);
my $pk = $sk->public_key;

my $file = __FILE__;
for my $case (
    [ref $sk, 'generate', @set],
    [ref $sk, 'from_seed', seed => $seed, @set],
    [ref $pk, 'from_raw', bytes => $pk->export_raw, @set],
    [$sk, 'sign', message => ''],
    [$pk, 'verify', signature => '', message => ''],
) {
    my ($obj, $method, $name, $value, @rest) = @$case;
    eval { $obj->$method(@rest) };
    like $@, qr/Missing argument $name at \Q$file\E line /, "$method missing argument";
    eval { $obj->$method(@rest, $name) };
    like $@, qr/Expected named arguments/, "$method odd argument count";
    eval { $obj->$method(@rest, $name => $value, $name => $value) };
    like $@, qr/Duplicate option $name/, "$method duplicate argument";
    eval { $obj->$method(@rest, $name => $value, rnd => '') };
    like $@, qr/Unknown option/, "$method unknown argument";
}

for my $case (['Crypt::MLDSA', 'backend_info'], [$sk, 'public_key'],
              [$sk, 'export_seed'], [$pk, 'export_raw']) {
    my ($obj, $method) = @$case;
    eval { $obj->$method('extra') };
    ok $@, "$method rejects extra arguments";
}

eval { $sk->sign({ message => '' }) };
like $@, qr/Expected named arguments/, 'hash reference';
eval { $sk->sign(message => bless({}, '0')) };
like $@, qr/Expected bytes for message/, 'false class name';
eval { $sk->sign(message => '', context => 'x' x 256) };
like $@, qr/Context exceeds/, 'oversized signing context';
eval { $pk->verify(message => '', signature => '', context => 'x' x 256) };
like $@, qr/Context exceeds/, 'oversized context even with a short signature';

{
    local $Carp::Verbose = 1;
    my $secret = 'test' x 8;
    eval { Crypt::MLDSA::PrivateKey->from_seed(@set, seed => $secret, extra => 1) };
    like $@, qr/Unknown option/, 'invalid seed import options';
    unlike $@, qr/\Q$secret\E/, 'seed absent from diagnostic';
}

for my $bad (undef, *STDOUT, [], {}, \'', "\x{100}") {
    eval { $sk->sign(message => $bad) };
    ok $@, 'bad message';
    eval { $pk->verify(message => '', signature => $bad) };
    ok $@, 'bad signature';
    eval { $sk->sign(message => '', context => $bad) };
    ok $@, 'bad context';
}
for ('', 'a' x 31, 'a' x 33) {
    eval { Crypt::MLDSA::PrivateKey->from_seed(@set, seed => $_) };
    like $@, qr/seed length/;
}
for ('', '65', "ML-DSA-44\0", 'ML-DSA-45') {
    eval { Crypt::MLDSA::PrivateKey->generate(parameter_set => $_) };
    like $@, qr/parameter set/;
}
my $number = 1234;
my $fake = bless \$number, ref $sk;
for ($fake, $pk) {
    eval { Crypt::MLDSA::PrivateKey::export_seed($_) };
    like $@, qr/Invalid/;
}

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
    eval { Crypt::MLDSA::PrivateKey->generate(@set) };
    like $@, qr/provider failure|Crypt::SysRandom failed/, 'generation failed';
    eval { $sk->sign(message => '') };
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
    my $key = Crypt::MLDSA::PrivateKey->generate(@set);
    is $key->export_seed, "\0" x 32;
    my $upgraded = "\xff";
    utf8::upgrade($upgraded);
    is $key->sign(message => $upgraded), $key->sign(message => "\xff", context => '');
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
my $sig = $sk->sign(message => $message, context => $ctx);
is $message, 'after';
ok $pk->verify(message => 'before', signature => $sig);

my $original = $sig;
tie my $mutate, 'Fetch', sub { $sig = ''; 'before' };
ok $pk->verify(signature => $sig, message => $mutate), 'signature snapshot survives FETCH';
is $sig, '';
$sig = $original;

{
    no warnings 'redefine';
    my $victim = Crypt::MLDSA::PrivateKey->from_seed(@set, seed => $seed);
    local *Crypt::SysRandom::random_bytes = sub {
        $victim->DESTROY;
        return 'r' x 32;
    };
    eval { $victim->sign(message => 'payload') };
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
        die 'Nested verification failed' unless $pk->verify(message => 'before', signature => $sig);
        return $rnd;
    };
    my $result = $sk->sign(message => $payload);
    ok $pk->verify(message => 'signed', signature => $result), 'reentrant RNG preserves message';
    ok $rnd eq 'r' x 32, 'native cleanup preserves provider-owned bytes';
}

tie my $destroy_public, 'Fetch', sub { $pk->DESTROY; '' };
my $second = $sk->public_key;
eval { $pk->verify(signature => '', message => $destroy_public) };
like $@, qr/destroyed/, 'validate key even for short signatures';
$pk = $second;

my $alias = $sk;
tie my $killer, 'Fetch', sub { $sk->DESTROY; '' };
eval { $sk->sign(message => $killer) };
like $@, qr/destroyed/;
$sk->DESTROY;
eval { $alias->export_seed };
like $@, qr/destroyed/;
ok $pk->verify(message => 'before', signature => $sig);
done_testing;
