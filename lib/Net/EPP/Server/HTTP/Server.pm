package Net::EPP::Server::HTTP::Server;
# ABSTRACT: an EPP-over-HTTPS (EoH) server.
use DateTime;
use IO::Socket::SSL;
use Net::EPP::Frame::Response;
use Net::EPP::ResponseCodes;
use Net::EPP::Server;
use Net::EPP::Server::HTTP::FakeSocket;
use Net::EPP::Server::HTTP::Session;
use Socket;
use Socket6;
use Storable;
use XML::LibXML;
use base qw(HTTP::Server::Simple::CGI);
use constant {
    HTTP_VERSION    => q{HTTP/1.1},
    SESSION_COOKIE  => q{SESSID},
    EPP_MEDIA_TYPE  => q{application/epp+xml},
};
use common::sense;

=pod

=head1 DESCRIPTION

This module implements the HTTPS transport for HTTP described in the
Internet-Draft
L<draft-ietf-regext-epp-https|https://www.ietf.org/archive/id/draft-ietf-regext-epp-https-01.html>.

It should not be used directly: use the interface in L<Net::EPP::Server::HTTP>
instead.

=cut

sub run {
    my ($self, %args) = @_;

    $self->{eoh_server} = delete($args{eoh_server});

    $self->{epp} = $self->{eoh_server}->{epp} = {
        'handlers'          => delete($args{'handlers'}) || {},
        'timeout'           => delete($args{'timeout'})  || 30,
        'client_ca_file'    => delete($args{'client_ca_file'}),
        'xsd_file'          => delete($args{'xsd_file'}),
        'log_dir'           => delete($args{'log_dir'}),
    };

    if ($self->{'epp'}->{'client_ca_file'}) {
        $args{'SSL_verify_mode'}    = SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        $args{'SSL_client_ca_file'} = $self->{'epp'}->{'client_ca_file'};
    }

    return $self->SUPER::run(%args);
}

sub handle_request {
    my ($self, $cgi) = @_;

    my ($session, $response);

    eval {
        if (q{GET} eq $cgi->request_method) {

            my $socket = Net::EPP::Server::HTTP::FakeSocket->new(
                #
                # CGI.pm doesn't make it easy to get this info so it's mocked
                # for now
                #
                peeraddr            => inet_pton(AF_INET, '127.0.0.1'),
                peerport            => 8080,
                peer_certificate    => undef,
            );

            $session = $self->{eoh_server}->init_session($socket);

            $response = $self->process_frame($Net::EPP::Server::HELLO->toString, $session);
            $response->header(q{Set-Cookie} => sprintf('%s=%s', SESSION_COOKIE, $session->{session_id}));

        } else {
            my $id = $cgi->cookie(SESSION_COOKIE);

            if (!$id) {
                $response = $self->http_error(401, q{Unauthorised});

            } else {
                $session = Net::EPP::Server::HTTP::Session->get($id);

                if (!$session) {
                    $response = $self->http_error(401, q{Unauthorised});

                } elsif (q{POST} ne $cgi->request_method) {
                    $response = $self->http_error(405, q{Only GET and POST are allowed});

                } elsif (EPP_MEDIA_TYPE ne $cgi->content_type) {
                    $response = $self->http_error(415, q{Content-type header MUST be }.EPP_MEDIA_TYPE);

                } else {
                    my $xml = $cgi->param(q{POSTDATA});

                    if (!$xml) {
                        $response = $self->http_error(400, q{Bad payload});

                    } else {
                        $response = $self->process_frame($xml, $session);

                    }
                }
            }
        }
    };

    if ($@) {
        print STDERR $@;
        $response = $self->http_error(500, q{Internal server error});
    }

    $response->header(q{Content-Type} => EPP_MEDIA_TYPE.q{;charset=UTF-8});

    my $code = $response->header(q{X-EPP-ResultCode}) || 1000;

    if (OK_BYE == $code || $code >= COMMAND_FAILED_BYE) {
        $response->header(q{Set-Cookie} => sprintf('%s=; expires=Thu, 01 Jan 1970 00:00:00 GMT', SESSION_COOKIE));
        Net::EPP::Server::HTTP::Session->destroy($session);

    } else {
        Net::EPP::Server::HTTP::Session->save($session);

    }

    print STDERR sprintf(
        "%s - - [%s] \"%s %s %s\" %03u %u \"%s\" \"%s\"\n",
        $cgi->remote_addr,
        DateTime->now->format_cldr('dd/MMM/YYYY:HH:mm:ss ZZZZZ'),
        $cgi->request_method,
        $cgi->request_uri,
        HTTP_VERSION,
        $response->code,
        $response->header('content-length'),
        $cgi->http('referer') || '',
        $cgi->http('user-agent') || '',
    );

    print HTTP_VERSION.' '.$response->as_string;
}

sub http_error {
    my ($self, $code, $message) = @_;
    my $error = HTTP::Response->new;

    $error->code($code);
    $error->message($message);

    return $error;
}

sub process_frame {
    my ($self, $xml, $session) = @_;

    my $frame = $self->{eoh_server}->process_frame($xml, $session);

    my $response = HTTP::Response->new(200);

    my $code = Net::EPP::ResponseCodes::OK;

    my $el = $frame->getElementsByTagName(q{result})->item(0);
    if ($el) {
        $code = $el->getAttribute(q{code});
    }

    $response->header(q{X-EPP-ResultCode} => $code);
    $response->content($frame->toString);

    return $response;
}

1;
