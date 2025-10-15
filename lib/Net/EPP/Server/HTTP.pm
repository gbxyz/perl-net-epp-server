package Net::EPP::Server::HTTP;
# ABSTRACT: a backwards-compatible EPP-over-HTTPS (EoH) server.
use Carp;
use Net::EPP::Server::HTTP::Server;
use base qw(Net::EPP::Server);
use common::sense;

=pod

=head1 SYNOPSIS

    Net::EPP::Server::HTTP->new->run(
        # the same arguments you'd give to Net::EPP::Server
    );

=head1 DESCRIPTION

This class provides a backwards-compatible way to support the HTTPS transport
for EPP described in the Internet-Draft
L<draft-ietf-regext-epp-https|https://www.ietf.org/archive/id/draft-ietf-regext-epp-https-01.html>.
It provides the same API as L<Net::EPP::Server>, so an existing EPP server that
uses that module can switch to running over HTTPS by simply changing the package
name used, from C<Net::EPP::Server> to C<Net::EPP::Server::HTTP>.

=cut

sub run {
    my ($self, %args) = @_;
    Net::EPP::Server::HTTP::Server->new->run(eoh_server => $self, %args);
}

sub main_loop           { croak(q{this should never be called!}) }
sub main_loop_iteration { croak(q{this should never be called!}) }
sub send_frame          { croak(q{this should never be called!}) }

1;
