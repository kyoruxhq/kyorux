use strict;
use warnings;
use IO::Socket::INET;
use Socket qw(inet_aton);

my ($echo_host, $echo_port) = @ARGV;
my $address = inet_aton($echo_host) or die "cannot resolve echo host";
my $endpoint = pack('C/a* C/a* C/a* C', 'srv-endpoint', 'compat', 'test', 0);
my $srv = pack('n3', 0, 5, $echo_port) . $endpoint;
my $socket = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 19553, Proto => 'udp')
    or die "cannot bind fixture resolver: $!";

while (defined(my $peer = $socket->recv(my $request, 4096))) {
    next if length($request) < 17 || unpack('x4n', $request) != 1;
    my ($offset, @labels) = (12);
    while ($offset < length($request)) {
        my $length = ord(substr($request, $offset++, 1));
        last if $length == 0;
        last if $length > 63 || $offset + $length >= length($request);
        push @labels, substr($request, $offset, $length);
        $offset += $length;
    }
    next if $offset + 4 > length($request) || substr($request, $offset - 1, 1) ne "\0";
    my ($type, $class) = unpack('n2', substr($request, $offset, 4));
    my $name = lc join('.', @labels);
    my $data = $class == 1 && $type == 33 && $name =~ /^srv-(?:service|target)\.compat\.test$/
        ? $srv : $class == 1 && $type == 1 && $name eq 'srv-endpoint.compat.test' ? $address : '';
    my $answer = length($data) ? pack('nnnNn', 0xc00c, $type, 1, 5, length($data)) . $data : '';
    my $response = substr($request, 0, 2) . pack('n5', 0x8180, 1, !!length($answer), 0, 0)
        . substr($request, 12, $offset - 8) . $answer;
    $socket->send($response, 0, $peer);
}
