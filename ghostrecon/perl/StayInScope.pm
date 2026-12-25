package StayInScope;
# Loaded before JoomScan. It stops redirects, which could lead to another host, keeps the request rate,
# and leaves out JoomScan's two exploit checks: exploitation is a separate module with its own confirmation.
use strict;
use warnings;
use LWP::UserAgent;
use Time::HiRes;

BEGIN {
    no warnings 'redefine', 'once';
    my $send = \&LWP::UserAgent::simple_request;
    *LWP::UserAgent::redirect_ok = sub { 0 };
    *LWP::UserAgent::simple_request = sub {
        # JoomScan only turns off the host name check, and newer Perl libraries check the rest as well.
        $_[0]->ssl_opts(SSL_verify_mode => 0);
        Time::HiRes::sleep($ENV{GHOSTRECON_DELAY} || 0);
        goto &$send;
    };
    *CORE::GLOBAL::do = sub {
        package main;       # a file loaded with "do" shares the variables of the calling package
        return if $_[0] =~ m{/exploit/(?:jckeditor|com_lfd)\.pl$};
        return CORE::do($_[0]);
    };
}

1;
