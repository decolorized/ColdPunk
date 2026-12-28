// The firmware's animated QR code (src/transfer/ur.c) on a PC, for the tests:
//   ursim enc <type> <bytes per part> <count>   file on stdin -> texts
//   ursim dec                                   texts on stdin -> file
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "transfer/ur.h"
static uint8_t buf[256*1024]; static char s[8192];
int main(int c,char**v){
  if(c==5){size_t n=fread(buf,1,sizeof buf,stdin);mw_ur_encoder*e=mw_ur_encoder_new(v[2],buf,n,(size_t)atoi(v[3]));if(!e)return 1;for(int i=atoi(v[4]);i-->0;){if(!mw_ur_encoder_next(e,s,sizeof s))return 1;puts(s);}return 0;}
  mw_ur_decoder*d=mw_ur_decoder_new(buf,sizeof buf);int k=0;
  while(!mw_ur_decoder_complete(d)&&fgets(s,sizeof s,stdin)){s[strcspn(s,"\n")]=0;k++;mw_ur_decoder_receive(d,s);}
  const uint8_t*p;size_t n;char t[33];if(mw_ur_decoder_result(d,&p,&n,t,sizeof t))return 1;
  fprintf(stderr,"%s %d\n",t,k);fwrite(p,1,n,stdout);return 0;}
