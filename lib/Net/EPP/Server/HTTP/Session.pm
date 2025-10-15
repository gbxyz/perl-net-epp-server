package Net::EPP::Server::HTTP::Session;
# ABSTRACT: session management functions for Net::EPP::Server::HTTP::Server.
use File::Spec;
use Storable;
use common::sense;

sub filename {
    my ($package, $id) = @_;
    return File::Spec->catfile(File::Spec->tmpdir, join('.', $package, $id, q{dat}));
}

sub get {
    my ($package, $id) = @_;

    my $session = eval {
        retrieve($package->filename($id));
    };

    return $session;
}

sub save {
    my ($package, $session) = @_;
    store($session, $package->filename($session->{session_id}));
}

sub destroy {
    my ($package, $session) = @_;
    unlink($package->filename($session->{session_id}));
}

1;

