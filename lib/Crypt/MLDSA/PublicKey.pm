package Crypt::MLDSA::PublicKey 0.001;

use v5.24;
use warnings;
use experimental 'signatures';
use Crypt::MLDSA ();
use parent -norequire, 'Crypt::MLDSA::_Key';

sub from_raw ($class, @args) {
    return _from_raw(Crypt::MLDSA::_args([qw(parameter_set bytes)], @args));
}

sub verify ($self, @args) {
    return _verify($self, Crypt::MLDSA::_args([qw(signature message context)], @args));
}

1;

__END__

=head1 NAME

Crypt::MLDSA::PublicKey - ML-DSA verification keys

=head1 CONSTRUCTOR

=head2 from_raw(parameter_set => $set, bytes => $bytes)

Requires the exact public key length for the L<Crypt::MLDSA> parameter set.

=head1 METHODS

=head2 verify(signature => $sig, message => $bytes, context => $context)

Returns true if the signature matches the message and optional context,
false otherwise. Invalid arguments and operational failures raise exceptions.

=head2 export_raw

Returns the raw key bytes without the parameter set.

=cut
