package Crypt::MLDSA::PrivateKey 0.001;

use v5.24;
use warnings;
use Crypt::MLDSA ();
use parent -norequire, 'Crypt::MLDSA::_Key';

1;

__END__

=head1 NAME

Crypt::MLDSA::PrivateKey - ML-DSA signing keys

=head1 CONSTRUCTORS

=head2 generate($set)

Generates a 32-byte seed with L<Crypt::SysRandom> and derives the key.

=head2 from_seed($set, $seed)

Restores a key from a 32-byte seed and its original L<Crypt::MLDSA>
parameter set. Never use a password as a seed.

=head1 METHODS

=head2 public_key

Returns an independent L<Crypt::MLDSA::PublicKey>.

=head2 sign($message [, $context])

Returns a detached signature using fresh randomness from L<Crypt::SysRandom>.
Omit C<$context> to use C<''>. An explicit C<undef> is invalid.

=head2 export_seed

Returns the 32-byte seed. Protect it like the private key.

=cut
