/* VYREX City: the address decides which version opens. ?live and ?play belong to the touch version. */
'use strict';
if (/[?&](live|play)\b/.test(location.search)) location.replace('play.html' + location.search); else VC.bootDay();
