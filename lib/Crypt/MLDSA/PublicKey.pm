package Crypt::MLDSA::PublicKey 0.001;

use v5.24;
use warnings;
use Crypt::MLDSA ();
use parent -norequire, 'Crypt::MLDSA::_Key';

1;

__END__

=head1 NAME

Crypt::MLDSA::PublicKey - ML-DSA verification keys

=head1 CONSTRUCTOR

=head2 from_raw($set, $bytes)

Requires the exact public key length for the L<Crypt::MLDSA> parameter set.

=head1 METHODS

=head2 verify($signature, $message [, $context])

Returns true if the signature matches the message and context, false otherwise.
Omit C<$context> to use C<''>. An explicit C<undef> is invalid.
Invalid arguments and operational failures raise exceptions.

=head2 export_raw

Returns the raw key bytes without the parameter set.

=cut
