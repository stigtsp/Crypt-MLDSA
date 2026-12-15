package Crypt::MLDSA;

use v5.24;
use warnings;
use experimental 'signatures';
use Crypt::SysRandom 0.009 ();
use XSLoader;

our $VERSION = '0.001';
XSLoader::load(__PACKAGE__, $VERSION);

require Crypt::MLDSA::PrivateKey;
require Crypt::MLDSA::PublicKey;

sub backend_info ($class) {
    my @options = qw(MLD_CONFIG_REDUCE_RAM);
    push @options, qw(
        MLD_CONFIG_USE_NATIVE_BACKEND_ARITH
        MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202
        MLD_CONFIG_CUSTOM_CAPABILITY_FUNC
    ) if defined &_implementation;
    return {
        module_version => $VERSION,
        backend        => 'mldsa-native',
        release        => 'v2.1.0',
        commit         => 'c9999d77599a9f0f0281ad745ad59a83f177b22c',
        parameter_sets => [qw(ML-DSA-44 ML-DSA-65 ML-DSA-87)],
        implementation => defined &_implementation ? _implementation() : 'portable C',
        build_options  => \@options,
        rng            => 'Crypt::SysRandom',
    };
}

sub _arg_error ($message) {
    # Verbose Carp traces can include the private seed.
    my (undef, $file, $line) = caller 2;
    die "$message at $file line $line.\n";
}

sub _args ($names, @args) {
    _arg_error('Expected named arguments') if @args % 2;
    my %values = map { $_ => undef } @$names;
    while (@args) {
        my ($name, $value) = splice @args, 0, 2;
        _arg_error('Unknown option')
            unless defined $name && ref($name) eq '' && exists $values{$name};
        _arg_error("Duplicate option $name") if defined $values{$name};
        _arg_error("Expected bytes for $name") unless defined $value && ref($value) eq '';
        $values{$name} = $value;
    }
    $values{context} //= '';
    return map { $values{$_} // _arg_error("Missing argument $_") } @$names;
}

package Crypt::MLDSA::_Key;

sub CLONE_SKIP ($class) { 1 }
sub STORABLE_freeze (@) { die "Cannot serialize ML-DSA keys with Storable\n" }
sub STORABLE_thaw   (@) { die "Cannot deserialize ML-DSA keys with Storable\n" }

1;

__END__

=head1 NAME

Crypt::MLDSA - Detached signatures with pure ML-DSA

=head1 SYNOPSIS

    use Crypt::MLDSA;

    my $sk = Crypt::MLDSA::PrivateKey->generate(parameter_set => 'ML-DSA-65');
    my $pk = $sk->public_key;

    my $message = 'payload';
    my $context = 'example.org/v1';
    my $sig = $sk->sign(message => $message, context => $context);

    die "Invalid signature\n" unless $pk->verify(
        message   => $message,
        context   => $context,
        signature => $sig,
    );

=head1 DESCRIPTION

C<Crypt::MLDSA> provides a Perl interface to ML-DSA, the post-quantum
digital signature algorithm defined in L<FIPS 204|https://doi.org/10.6028/NIST.FIPS.204>.
It uses the bundled mldsa-native library.

Use a L<private key|Crypt::MLDSA::PrivateKey> to sign a message. The
signature is detached, so you can store or send it separately. Anyone
with the corresponding L<public key|Crypt::MLDSA::PublicKey> can verify
the signature against the original message.

Key objects survive C<fork> but cannot be shared across Perl threads
or serialized with L<Storable>.

=head2 Signing and verification

Messages, signatures and contexts are byte strings. Encode text explicitly.
C<undef>, references, typeglobs and characters above 255 are invalid.

Use the same C<context> for signing and verification. It defaults to
C<''> and may contain up to 255 bytes.

C<verify> returns false for invalid signatures, including those of the
wrong length. Invalid arguments and operational failures raise exceptions.

=head2 Sizes in bytes

    Parameter set    Public key    Signature    Private seed
    ML-DSA-44              1312         2420              32
    ML-DSA-65              1952         3309              32
    ML-DSA-87              2592         4627              32

=head2 Crypt::MLDSA->backend_info

Returns a hash reference with version and build details, parameter sets,
and randomness provider. C<implementation> is C<portable C>, C<AVX2>,
C<NEON>, or C<NEON+SHA3>.

=head1 AUTHOR

Stig Palmquist

=head1 LICENSE

The bindings are licensed under the same terms as Perl itself.

L<mldsa-native|https://github.com/pq-code-package/mldsa-native> is available
under Apache-2.0, ISC or MIT. Its documentation is licensed under
L<CC BY 4.0|https://creativecommons.org/licenses/by/4.0/>.

Test vectors come from the National Institute of Standards and Technology
(F<t/vectors/nist/LICENSE>) and Wycheproof (Apache-2.0).

=cut
