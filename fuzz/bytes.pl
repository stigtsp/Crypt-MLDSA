use v5.24;
use warnings;
use Crypt::MLDSA;

binmode STDIN;
local $/;
my $input = <STDIN> // '';
my $pk = Crypt::MLDSA::PrivateKey->from_seed(
    parameter_set => 'ML-DSA-44', seed => "\0" x 32,
)->public_key;
my $wide = pack 'U*', unpack 'n*', $input;
for my $value ($input, $wide) {
    eval { $pk->verify(message => $value, signature => $input) };
    die $@ if $@ && $@ !~ /Wide character/;
}
