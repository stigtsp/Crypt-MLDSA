package Crypt::MLDSA::PrivateKey 0.001;

use v5.24;
use warnings;
use experimental 'signatures';
use Crypt::MLDSA ();
use parent -norequire, 'Crypt::MLDSA::_Key';

sub generate ($class, @args) {
    return _generate(Crypt::MLDSA::_args([qw(parameter_set)], @args));
}

sub from_seed ($class, @args) {
    return _from_seed(Crypt::MLDSA::_args([qw(parameter_set seed)], @args));
}

sub sign ($self, @args) {
    return _sign($self, Crypt::MLDSA::_args([qw(message context)], @args));
}

1;

__END__

=head1 NAME

Crypt::MLDSA::PrivateKey - ML-DSA signing keys

=head1 CONSTRUCTORS

=head2 generate(parameter_set => $set)

Generates a 32-byte seed with L<Crypt::SysRandom> and derives the key.

=head2 from_seed(parameter_set => $set, seed => $bytes)

Restores a key from a 32-byte seed and its original L<Crypt::MLDSA>
parameter set. Never use a password as a seed.

=head1 METHODS

=head2 public_key

Returns an independent L<Crypt::MLDSA::PublicKey>.

=head2 sign(message => $bytes, context => $context)

Returns a detached signature using fresh randomness from L<Crypt::SysRandom>.
C<context> defaults to C<''> and accepts up to 255 bytes.

=head2 export_seed

Returns the 32-byte seed. Protect it like the private key.

=cut
