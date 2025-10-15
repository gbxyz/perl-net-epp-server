package Net::EPP::Server::HTTP::FakeSocket;
# a fake socket class for Net::EPP::Server::HTTP::Server.
use common::sense;

sub new {
    my $package = shift;
    bless({@_}, $package);
}

sub peeraddr            { shift->{peeraddr} }
sub peerport            { shift->{peerport} }
sub peer_certificate    { shift->{peer_certificate} }

1;
