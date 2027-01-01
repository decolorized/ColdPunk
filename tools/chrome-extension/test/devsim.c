// The firmware's real exchange code behind stdin/stdout (COBS serial frames):
// link.c + wallet_ops.c + sign.c, with a fixed test seed. Every confirmation
// on the "screen" is answered yes; --decline answers no to signing.
// --ble: the same through cpb1_link.c; stdin and stdout then carry events,
// type | length u16 | data: C(onnect) S(ubscribe) W(rite) D(isconnect) in,
// N(otify) D(rop) out. The code goes to stderr. --pair ticks "Remember this
// PC"; SIGUSR1 forgets all PCs. MTU: environment.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include "transfer/link.h"
#include "transfer/cpb1.h"
#include "crypto/random.h"
#include "monero/file_formats.h"
#include "monero/address.h"
#include "monero/mnemonic.h"
#include "wallet/file_store.h"
#include "wallet/ki_cache.h"
#include "wallet/secure_storage.h"
#include "wallet/wallet_ops.h"
#include "wallet/wallet_store.h"
#include "hal/hal.h"
#include "hal/log.h"
void mw_host_store_set_dir(const char*); void mw_host_store_reset(void);
#define CAP MW_TRANSFER_MAX_FILE
#if MW_MAX_EXPORTED_OUTPUTS > 2700      // firmware 0.3.89: says how much it takes now; ROOM=bytes, none: as before
#define HANDLE mw_link_handle_usb
static uint32_t room(void){return (uint32_t)atoi(getenv("ROOM"));}
#define SET_ROOM() do{if(getenv("ROOM"))mw_link_set_room(room);}while(0)
#else
#define HANDLE mw_link_handle
#define SET_ROOM() do{}while(0)
#endif
static uint8_t rxb[MW_LINK_MAX_MSG+MW_LINK_MAX_MSG/254+16], rsp[MW_LINK_MAX_MSG], fr[MW_LINK_MAX_MSG+MW_LINK_MAX_MSG/254+16], file[CAP], out[CAP];
static mw_account_keys_t K; static int decline; static mw_network_t NET=MW_NET_MAINNET;
static const uint8_t UK[32]={7,7,7,7,1,2,3,4,5,6};
#define MASK ((uint8_t)((1u<<MW_FILE_KIND_OUTPUTS)|(1u<<MW_FILE_KIND_UNSIGNED_TX)))
static int classify(const uint8_t*d,size_t n,char*w,size_t c){switch(mw_file_detect(d,n)){case MW_FMT_OUTPUTS:return MW_FILE_KIND_OUTPUTS;case MW_FMT_UNSIGNED_TX:return MW_FILE_KIND_UNSIGNED_TX;default:snprintf(w,c,"not a file for this device");return -1;}}
static int hid;
static void sendf(const uint8_t*m,size_t n){if(hid){uint8_t r[MW_LINK_HID_DATA];size_t c=mw_link_hid_report_count(n);for(size_t i=0;i<c;i++){mw_link_hid_report(m,n,i,r);fwrite(r,1,sizeof r,stdout);}fflush(stdout);return;}size_t f=mw_link_serial_frame(m,n,fr,sizeof fr);fwrite(fr,1,f,stdout);fflush(stdout);}
static int ble,log_n;static struct{uint8_t lv;char t[160];}log_q[8];
static void logp(int lv,const char*t){size_t n=0;fprintf(stderr,"DEV %s\n",t);if(ble){if(log_n<8){log_q[log_n].lv=(uint8_t)lv;snprintf(log_q[log_n++].t,160,"%s",t);}return;}if(mw_link_msg_build(MW_LINK_EVT_LOG,(uint8_t)lv,(const uint8_t*)t,(uint32_t)strlen(t),rsp,sizeof rsp,&n)==MW_OK)sendf(rsp,n);}
static volatile sig_atomic_t away;static void on_usr2(int s){(void)s;away=!away;}   // SIGUSR2: another screen is open
static void work(void){if(away)return;
  size_t len=0,pl=0,ol=0; mw_ops_error_t er; memset(&er,0,sizeof er);
  int k=mw_link_inbox_any(&len);
  if(k>=0&&mw_link_inbox_take((mw_file_kind_id_t)k,file,sizeof file,&len)==MW_OK){
    if(k==MW_FILE_KIND_OUTPUTS){ mw_link_chain_t ch; if(mw_link_chain_take(&ch))fprintf(stderr,"DEV chain tip=%u from=%u first=%u\n",(unsigned)ch.tip,(unsigned)ch.scan_from,(unsigned)ch.first); mw_ki_export_info_t i; mw_ki_saved_info_t sv;
      static int asked; const char*no=getenv("KI_DECLINE");    // KI_DECLINE=n: answers no to the n-th export
      if(no&&++asked==atoi(no)) logp(0,"key image export declined on the device");
      else if(mw_ops_outputs_inspect(&K,file,len,&pl,&i,&er)||mw_ops_outputs_to_keyimages_x(&K,file,pl,false,out,sizeof out,&ol,&sv,NULL,&er)){logp(1,er.text);}
      else {fprintf(stderr,"DEV key images count=%u offset=%u\n",(unsigned)i.count,(unsigned)i.offset);mw_link_outbox_put(MW_FILE_KIND_KEYIMAGES,out,ol);
        uint64_t sum=0,gi=0;uint32_t n=0,un=0;bool old=false,whole=false;mw_ki_cache_balance(&sum,&n,&un);mw_ki_cache_first_output(&gi,&old,&whole);
        fprintf(stderr,"DEV cache count=%u balance=%llu outputs=%u unknown=%u first=%llu whole=%d\n",(unsigned)mw_ki_cache_count(),(unsigned long long)sum,(unsigned)n,(unsigned)un,(unsigned long long)gi,whole);}
    } else { static mw_sign_session_t s; static mw_tx_review_t rv; memset(&s,0,sizeof s);
      if(mw_ops_unsigned_inspect(&K,NET,file,len,&s,true,&rv,&er)) logp(1,er.text);
      else { for(uint32_t t=0;t<rv.n_txes;t++)for(int j=0;j<rv.sum[t].n_recipients;j++)fprintf(stderr,"DEV REVIEW to=%s amount=%llu fee=%llu change=%llu\n",rv.sum[t].recipients[j],(unsigned long long)rv.sum[t].amounts[j],(unsigned long long)rv.sum[t].fee,(unsigned long long)rv.sum[t].change);
        if(decline) logp(0,"signing declined on the device");
        else if(mw_ops_unsigned_sign(&K,&s,out,sizeof out,&ol,NULL,&er)) logp(1,er.text);
        else {fprintf(stderr,"DEV signed\n");mw_link_outbox_put(MW_FILE_KIND_SIGNED_TX,out,ol);} }
      mw_ops_sign_session_end(&s);
    }
  }
  uint8_t r=mw_link_request_take();
  if(r){char j[640];size_t n=0;mw_ops_wallet_export(&K,NET,"sim",getenv("HEIGHT")?(uint32_t)atoi(getenv("HEIGHT")):1,r==2,j,sizeof j,&n);mw_link_outbox_put(MW_FILE_KIND_WALLET_EXPORT,(uint8_t*)j,n);}
}
static void info(mw_link_info_t*o,void*c){(void)c;snprintf(o->fw_version,sizeof o->fw_version,"sim");snprintf(o->board,sizeof o->board,"host");snprintf(o->wallet_name,sizeof o->wallet_name,"sim");o->unlocked=1;o->wallet_count=1;o->network=NET;}
static bool ble_log(uint8_t*lv,char*t,size_t c){if(!log_n)return false;*lv=log_q[0].lv;snprintf(t,c,"%s",log_q[0].t);memmove(log_q,log_q+1,sizeof log_q[0]*(size_t)--log_n);return true;}
static void ev(char t,const uint8_t*d,size_t n){uint8_t h[3]={(uint8_t)t,(uint8_t)n,(uint8_t)(n>>8)};fwrite(h,1,3,stdout);if(n)fwrite(d,1,n,stdout);fflush(stdout);}
static volatile sig_atomic_t forget;static void on_usr1(int s){(void)s;forget=1;}
static uint32_t now_ms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint32_t)(t.tv_sec*1000+t.tv_nsec/1000000);}
static int ble_main(int pair){
  static const char*NAME="ColdPunk 1A2B-3C4D";
  cpb1_port_t port={mw_link_handle_ble,ble_log,NULL,NULL,NULL};cpb1_dev_t*d=cpb1_dev_create(&port,CPB1_RX_WINDOW);
  static mw_pair_table_t tab;mw_pair_new_dev_key(&tab,mw_random_bytes);
  if(!d||!cpb1_dev_set_identity(d,NAME,NAME+9))return 1;
  signal(SIGUSR1,on_usr1);cpb1_dev_set_pairs(d,&tab);
  const uint16_t mtu=(uint16_t)(getenv("MTU")?atoi(getenv("MTU")):247);
  uint8_t f[600];char shown[8]="";bool con=false;struct pollfd p={0,POLLIN,0};
  for(;;){
    if(poll(&p,1,5)>0){uint8_t h[3];if(read(0,h,3)!=3)return 0;size_t n=h[1]|h[2]<<8,g=0;while(g<n){ssize_t r=read(0,f+g,n-g);if(r<=0)return 0;g+=(size_t)r;}
      if(h[0]=='C'){cpb1_dev_connect(d,mtu,now_ms());con=true;shown[0]=0;}
      if(h[0]=='S')cpb1_dev_subscribe(d,true);
      if(h[0]=='W'){if(n>mtu-3u){fprintf(stderr,"DEV frame longer than the MTU\n");return 1;}cpb1_dev_on_frame(d,f,n,now_ms());}
      if(h[0]=='D'){cpb1_dev_disconnect(d);con=false;}}
    if(forget){forget=0;tab.n=0;cpb1_dev_set_pairs(d,&tab);}
    if(!con)continue;
    cpb1_dev_tick(d,now_ms());cpb1_status_t st;cpb1_dev_status(d,&st);
    if(st.state==CPB1_S_CONNECTED&&strcmp(shown,st.code)){strcpy(shown,st.code);fprintf(stderr,"CODE %s\n",shown);}
    mw_link_set_ble(true,st.state==CPB1_S_READY);
    if(pair&&st.pair_offer&&!st.pair_sent&&mw_pair_add(&tab,st.pair_offer_pub,(const uint8_t*)st.pair_offer_name,strlen(st.pair_offer_name))){cpb1_dev_set_pairs(d,&tab);cpb1_dev_pair_accept(d,tab.dev_pub);fprintf(stderr,"DEV remembered\n");}
    if(st.state==CPB1_S_READY)work();
    for(size_t n;(n=cpb1_dev_next_frame(d,f,sizeof f));)ev('N',f,n);
    if(cpb1_dev_drop_wanted(d)){fprintf(stderr,"DEV drop %u%s\n",st.end_reason,st.paired?" paired":"");cpb1_dev_disconnect(d);con=false;ev('D',f,0);}
  }}
int main(int c,char**v){int pair=0;
  uint8_t seed[32]; for(int i=0;i<32;i++)seed[i]=(uint8_t)(0x40+i); seed[31]=0;
  for(int i=1;i<c;i++){if(!strcmp(v[i],"--hid"))hid=1;if(!strcmp(v[i],"--ble"))ble=1;if(!strcmp(v[i],"--pair"))pair=1;if(!strcmp(v[i],"--decline"))decline=1;if(!strcmp(v[i],"--seed2"))seed[0]^=9;}
  mw_seed_to_keys(MW_SEED_MONERO_LEGACY,seed,32,"",&K);
  if(c>1&&!strcmp(v[1],"--keys")){for(int i=0;i<32;i++)printf("%02x",K.sec.spend.b[i]);puts("");for(int i=0;i<32;i++)printf("%02x",K.sec.view.b[i]);puts("");return 0;}
  mw_host_store_set_dir(getenv("STORE")?getenv("STORE"):"/tmp/devsim_store"); mw_host_store_reset(); uint32_t id=0;
  if(mw_secure_key_provision()||mw_secure_user_key_set(UK)||mw_wallet_store_init()||mw_fstore_init()||mw_wallet_create_pp("sim",MW_SEED_MONERO_LEGACY,seed,32,1,"",NULL,&id)||mw_ki_cache_open(id,0,&K)){fprintf(stderr,"store\n");return 1;}
  mw_link_init();SET_ROOM();mw_link_set_up(true,MW_LINK_CAP_SERIAL|MW_LINK_CAP_HID);mw_link_set_classifier(classify);mw_link_set_info_provider(info,NULL);mw_link_set_state(MW_LINK_STATE_WALLET,MASK);
  signal(SIGUSR2,on_usr2);
  if(ble)return ble_main(pair);
  mw_link_rx_t rx;mw_link_rx_init(&rx,hid?MW_LINK_TRANSPORT_HID:MW_LINK_TRANSPORT_SERIAL,rxb,sizeof rxb);
  uint8_t b[MW_LINK_HID_DATA]; const size_t st=hid?sizeof b:1; while(fread(b,1,st,stdin)==st){size_t u=0; if(mw_link_rx_feed(&rx,b,st,&u)){size_t n=HANDLE(rx.buf,rx.len,rsp,sizeof rsp);mw_link_rx_reset(&rx);if(n)sendf(rsp,n);work();}}
  return 0;}
