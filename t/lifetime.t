use v5.24;
use warnings;
use Config;
use Test::More;
use Scalar::Util qw(weaken);
use Storable ();
use Crypt::MLDSA;

my @set = (parameter_set => 'ML-DSA-87');
my $sk = Crypt::MLDSA::PrivateKey->generate(@set);
my $pk = $sk->public_key;

for my $key ($sk, $pk) {
    my $class = ref $key;
    eval { Storable::freeze($key) };
    like $@, qr/Cannot serialize/, "$class blocks Storable freeze";
    eval { Storable::dclone($key) };
    like $@, qr/Cannot serialize/, "$class blocks Storable clone";
    eval { $key->STORABLE_thaw(0, '') };
    like $@, qr/Cannot deserialize/, "$class blocks Storable thaw";
}

{
    my $temp = Crypt::MLDSA::PrivateKey->from_seed(@set, seed => $sk->export_seed);
    my $public = $temp->public_key;
    my $weak = $temp;
    weaken $weak;
    undef $temp;
    ok !defined $weak, 'public key does not retain private key';
    is $public->export_raw, $pk->export_raw, 'public key owns its bytes';
    my $alias = $public;
    $public->DESTROY;
    $public->DESTROY;
    eval { $alias->export_raw };
    like $@, qr/destroyed/, 'destruction invalidates public key aliases';
}

SKIP: {
    skip 'Perl without ithreads', 2 unless $Config{useithreads};
    require threads;
    my $thread = threads->create(sub {
        my $inherited = eval { $sk->export_seed };
        my $local = Crypt::MLDSA::PrivateKey->generate(@set);
        my $sig = $local->sign(message => '');
        return [$inherited, $local->public_key->verify(message => '', signature => $sig)];
    });
    my $result = $thread->join;
    is $result->[0], undef, 'cloned key unavailable';
    ok $result->[1], 'independent thread key';
}

SKIP: {
    skip 'Perl without fork', 2 unless $Config{d_fork};
    my $pid = open my $pipe, '-|';
    die $! unless defined $pid;
    if (!$pid) {
        binmode STDOUT;
        print $sk->sign(message => 'fork');
        require POSIX;
        STDOUT->flush;
        POSIX::_exit(0);
    }
    local $/;
    my $sig = <$pipe>;
    close $pipe or die 'child failed';
    ok $pk->verify(message => 'fork', signature => $sig), 'child key';
    isnt $sk->sign(message => 'fork'), $sig, 'fresh randomness';
}
done_testing;
