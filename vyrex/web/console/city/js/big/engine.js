/* VYREX City: the drawing. A modern city at its real size (one unit is one metre), lit like a
   photograph: a sun with soft shadows, haze, glass that mirrors the sky, rooms behind the windows,
   wet streets and a river. Raw WebGL 2 with no library, so it runs with the network cable out
   (D-044, D-081). It builds on the small engine in js/engine.js.

   There are two ways to see the same city. The normal one is what everybody sees. The VYREX view
   spreads from the tower like a wave (u_vr is how far it has come): walls turn dark, the network
   under the streets becomes visible, and what is wrong is red.

   One frame:
     1. the world seen from the sun, near and far     -> shadows
     2. the world upside down, small                  -> the river, the pool, wet streets
     3. buildings, land, water, sky, lights           -> a high-range picture
     4. depth -> contact shading; bright parts -> glow; then film-like colours -> the screen */
'use strict';
(() => {
const SIZE = 1280, CELL = 10, SHADOW = 3072, SHORE = 516, FAR = 904, RIVER = -4, NEAR = 1, END = 9000, BR0 = 495, BRL = 435;
VC.BIG = { SIZE, CELL, PITCH: 110, SHORE, FAR, RIVER, BR0, BRL, PARKX: 220, PARKZ: 165 };
VC.bridgeY = z => { const u = VC.clamp((z - BR0) / BRL); return 6 * (1 - Math.cos(u * Math.PI * 2)); };

const BIG = `
uniform float u_time,u_night,u_lit,u_fogd,u_fogh,u_flash,u_wet,u_shon,u_flip,u_mir,u_vk,u_vr,u_vs,u_cut,u_cloud; uniform vec3 u_eye,u_sun,u_sunc,u_amb,u_hz,u_zn,u_glow;
uniform vec4 u_lp[10],u_lc[10],u_pp[4],u_pc[4]; uniform highp sampler2DShadow u_shadow,u_shadow2; uniform mat4 u_svp,u_svp2;
const vec3 COOL=vec3(.42,.80,1.),REDC=vec3(1.,.075,.035),LAMP=vec3(1.,.73,.47);
float h11(float p){p=fract(p*.1031);p*=p+33.33;p*=p+p;return fract(p);}
float h21(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h21(i),h21(i+vec2(1,0)),f.x),mix(h21(i+vec2(0,1)),h21(i+vec2(1,1)),f.x),f.y);}
float fbm(vec2 p){float a=.5,s=0.;for(int i=0;i<4;i++){s+=a*noise(p);p=mat2(1.6,1.2,-1.2,1.6)*p;a*=.5;}return s;}
/* the sky without clouds; in the VYREX view it is almost black */
vec3 skyc(vec3 d){float y=clamp(d.y,0.,1.),s=max(dot(d,u_sun),0.);vec3 c=mix(u_hz,u_zn,1.-pow(1.-y,4.));c+=u_glow*(pow(s,8.)*.12+pow(s,40.)*.42)+u_flash*vec3(.30,.34,.45);return mix(c,vec3(.0035,.0060,.0100)+vec3(.008,.017,.026)*pow(1.-y,7.),u_vs);}
/* what a window mirrors: sky, clouds, a skyline, and the street when it looks down */
vec3 envc(vec3 r){float y=abs(r.y);vec3 c=skyc(vec3(r.x,y,r.z));
  if(r.y>.03){vec2 p=r.xz/(y+.22)*1.4;float n=fbm(p),cv=smoothstep(.60-u_cloud*.45,.96-u_cloud*.40,n);c=mix(c,(u_hz*.85+u_sunc*.11+u_amb*.25)*(1.-u_vs*.95),cv*.55*smoothstep(.03,.25,y));}
  float a=atan(r.x,r.z)*7.,g=h21(vec2(floor(a*3.3),3.)),sk=.035+.24*g*g*(.4+.6*h21(vec2(floor(a*3.3),8.))),b=smoothstep(sk+.004,sk-.004,y);
  vec3 town=(u_amb*(.26+.16*g)+u_sunc*(.03+.03*g)+LAMP*u_night*.05*step(.80,h21(floor(vec2(a*40.,y*260.)))))*(1.-u_vs*.93); c=mix(c,town,b*.85); return r.y<0.?mix(c,town*.8,smoothstep(0.,-.06,r.y)):c;}
/* haze: thicker near the ground, and brighter towards the sun */
vec3 fog(vec3 c,vec3 w){vec3 d=w-u_eye;float l=length(d);d/=l;float k=.016,dy=abs(d.y)<1e-3?1e-3:d.y,g=u_fogh*exp(-max(u_eye.y,0.)*k)*(1.-exp(-min(l*dy*k,60.)))/(dy*k);
  float a=1.-exp(-pow(l*u_fogd,1.35)-g); return mix(c,mix(skyc(vec3(d.x,abs(d.y)*.22+.018,d.z)),u_hz*(1.-u_vs),.35),clamp(a*(1.-.75*u_vs),0.,1.));}
vec3 lamps(vec3 w,vec3 n){vec3 s=vec3(0);for(int i=0;i<10;i++){if(u_lp[i].w<=0.)continue;vec3 d=u_lp[i].xyz-w;float l=length(d),a=max(1.-l/u_lp[i].w,0.);s+=u_lc[i].rgb*a*a*(.2+.8*max(dot(n,d/l),0.));}return s;}
/* a wave of light on the ground: place, how far, how wide */
vec3 rings(vec3 w){vec3 s=vec3(0);for(int i=0;i<4;i++){if(u_pc[i].a<=0.)continue;float d=(length(w.xz-u_pp[i].xy)-u_pp[i].z)/u_pp[i].w;s+=u_pc[i].rgb*(d<0.?exp(d*.55)*.45+exp(-d*d):exp(-d*d*3.))*u_pc[i].a;}return s;}
/* lenses: round places where the VYREX view is open while the rest of the city stays as it is */
uniform vec3 u_lens[12]; uniform float u_lensn;
float vview(vec2 p){float v=u_vk*smoothstep(0.,36.+u_vr*.05,u_vr-length(p)); for(int i=0;i<12;i++){ if(float(i)>=u_lensn) break; vec3 l=u_lens[i]; v=max(v,smoothstep(0.,6.,l.z-length(p-l.xy))); } return v;}
vec3 vband(vec2 p){float d=(u_vr-length(p))/(7.+u_vr*.022);vec3 c=COOL*(exp(-min(d*d*2.,60.))*1.5+step(0.,d)*exp(-max(d,0.)*.8)*.30)*u_vk*step(1.,u_vr); for(int i=0;i<12;i++){ if(float(i)>=u_lensn) break; vec3 l=u_lens[i]; float e=(l.z-length(p-l.xy))*.55; c+=COOL*exp(-min(e*e,60.))*.9*smoothstep(4.,20.,l.z); } return c;}
float pcf(highp sampler2DShadow s,vec3 p,float t){float a=h21(gl_FragCoord.xy)*6.2832,c=cos(a),q=sin(a),r=0.;mat2 m=mat2(c,q,-q,c);
  const vec2 P[8]=vec2[8](vec2(-.33,-.82),vec2(.62,-.58),vec2(-.88,-.05),vec2(.14,-.20),vec2(.90,.22),vec2(-.42,.42),vec2(.32,.60),vec2(-.10,.96));for(int i=0;i<8;i++)r+=texture(s,vec3(p.xy+m*P[i]*t,p.z));return r*.125;}
float shade(vec3 w,vec3 n){if(u_shon<.5)return 1.;float nl=max(dot(n,u_sun),0.);vec3 p=(u_svp*vec4(w+n*(.10+.35*(1.-nl)),1.)).xyz*.5+.5;vec2 e=abs(p.xy-.5);
  if(max(e.x,e.y)<.488&&p.z<1.)return pcf(u_shadow,vec3(p.xy,p.z-.00025),2.1/${SHADOW}.); p=(u_svp2*vec4(w+n*(.5+1.6*(1.-nl)),1.)).xyz*.5+.5;e=abs(p.xy-.5);float m=max(e.x,e.y);if(m>.495||p.z>1.)return 1.;return mix(pcf(u_shadow2,vec3(p.xy,p.z-.0005),1.3/${SHADOW}.),1.,smoothstep(.42,.495,m));}
vec3 light(vec3 w,vec3 n,float ao){float nl=max(dot(n,u_sun),0.);return (u_amb*(.66+.34*n.y)+u_sunc*.055*(1.-.6*n.y))*ao+u_sunc*nl*(nl>0.?shade(w,n):0.)+lamps(w,n)+LAMP*u_night*.20*exp(-max(w.y,0.)*.15)*(1.-u_vs)+u_flash*vec3(.8,.9,1.2)*(.3+.7*max(n.y,0.));}
`;
const TURN = `vec3 qr(vec4 q,vec3 v){return v+2.*cross(q.xyz,cross(q.xyz,v)+q.w*v);}
`;
const INST = `layout(location=0) in vec3 a_pos; layout(location=1) in vec3 a_nrm; layout(location=2) in vec4 i_pos; layout(location=3) in vec4 i_rot; layout(location=4) in vec4 i_siz; layout(location=5) in vec4 i_col; layout(location=6) in vec4 i_st;
`;
const LEAF = `uniform float u_time; vec3 leaf(vec3 a,vec3 s,vec4 p){ float h=a.y*a.y*s.y,t=u_time; return a*s+vec3(sin(t*1.1+p.x*.13+p.w*9.),0.,cos(t*.9+p.z*.11+p.w*7.))*h*.010+vec3(sin(t*3.1+a.x*17.+p.w*40.),cos(t*2.7+a.z*19.),0.)*step(.34,a.y)*.018; }
`;
/* leaves are cut out of small flat pieces: a_nrm is longest in the middle of a piece and 2 for wood */
const CUT = `float cut(vec3 l,float e,float sd){ float n=noise(l.xz*6.7+l.y*5.3+sd*30.)*.5+noise(l.xy*15.3+l.z*11.1+sd*9.)*.5,t=mix(.80,.20,smoothstep(.30,.95,e)),w=clamp(length(fwidth(l))*2.2,.03,.45); return e>1.5?1.:smoothstep(t-w,t+w,n+.02); }
`;
const VS_OBJ = HEAD + INST + TURN + LEAF + `uniform mat4 u_vp; uniform float u_flip,u_dyn,u_mir; uniform vec3 u_eye; uniform sampler2D u_state;
out vec3 v_w,v_n,v_l,v_ln,v_ld; flat out vec4 v_ss,v_ck,v_st; flat out float v_seed;
void main(){ vec3 p=a_pos*i_siz.xyz,n=a_nrm/max(i_siz.xyz,1e-3); if(i_siz.w>4.5&&i_siz.w<5.5) p=leaf(a_pos,i_siz.xyz,i_pos); v_l=p; v_ln=a_nrm; v_ss=i_siz; v_ck=i_col; v_seed=i_pos.w;
  v_st=u_dyn>.5?i_st:max(abs(i_pos.x),abs(i_pos.z))<${SIZE / 2 - 2}.?texelFetch(u_state,ivec2((i_pos.xz+${SIZE / 2}.)/${CELL}.),0):vec4(0);
  v_w=qr(i_rot,p)+i_pos.xyz; v_n=qr(i_rot,n); v_ld=qr(vec4(-i_rot.xyz,i_rot.w),v_w-u_eye); gl_Position=u_vp*vec4(v_w.x,u_flip<0.?2.*u_mir-v_w.y:v_w.y,v_w.z,1.); }`;
const VS_SHADE = HEAD + INST + TURN + LEAF + `uniform mat4 u_svp; out vec3 v_l; out float v_e,v_s; void main(){ vec3 p=i_siz.w>4.5&&i_siz.w<5.5?leaf(a_pos,i_siz.xyz,i_pos):a_pos*i_siz.xyz; v_l=p; v_e=length(a_nrm); v_s=i_pos.w; gl_Position=u_svp*vec4(qr(i_rot,p)+i_pos.xyz,1.); }`;
const FS_NONE = HEAD + `void main(){}`;
const HASH = `float h21(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);} float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h21(i),h21(i+vec2(1,0)),f.x),mix(h21(i+vec2(0,1)),h21(i+vec2(1,1)),f.x),f.y);}
`;
const FS_LSHADE = HEAD + HASH + CUT + `in vec3 v_l; in float v_e,v_s; void main(){ if(cut(v_l,v_e,v_s)<.5) discard; }`;
/* kinds: 0 building (extra is the wall type), 1 lamp, 2 plain, 3 painted steel, 4 the tower, 5 leaves, 6 car paint,
   7 inside a building, 8 barrier, 10 big screen, 11 concrete, 12 a building that can be opened, 13 letters, 14 bridge road */
const FS_OBJ = HEAD + BIG + CUT + `
in vec3 v_w,v_n,v_l,v_ln,v_ld; flat in vec4 v_ss,v_ck,v_st; flat in float v_seed; uniform sampler2D u_text; uniform vec4 u_board[3]; uniform float u_wide[16],u_chg,u_open,u_dyn; out vec4 o;
/* the room behind a window: p is where the look enters, d where it goes, s how big the room is */
vec3 room(vec3 p,vec3 d,vec3 s,float r,vec3 lamp,vec3 amb){ d+=vec3(1e-4); vec3 i=1./d,t=max(-p*i,(s-p)*i); float m=min(t.x,min(t.y,t.z)); vec3 h=p+d*m,q=h/s,c; float dp=1.-.45*q.z;
  if(t.y<=m){ if(d.y>0.){ vec2 g=fract(vec2(h.x/1.9+r,h.z/2.3)); float pan=step(.22,g.x)*step(g.x,.78)*step(.34,g.y)*step(g.y,.66); return lamp*(.40+2.1*pan)*dp+amb*.5; } c=vec3(.16,.14,.12); dp*=.8; }
  else if(t.z<=m){ float a=floor(h.x/1.1),k=h21(vec2(a,r*77.)),f=step(q.y,.18+.42*k*step(.35,k)); c=mix(mix(vec3(.62,.58,.52),vec3(.42,.46,.50),step(.6,fract(r*7.))),vec3(.10,.085,.075),f); }
  else { float f=step(q.y,.26)*step(.25,fract(h.z*.45+r)); c=mix(vec3(.55,.52,.47),vec3(.12,.10,.09),f); }
  return c*(lamp*(.35+.75*q.y)*dp+amb); }
void main(){
  if(u_flip<0.&&v_w.y<u_mir+.05) discard;
  vec3 N=normalize(v_n),E=normalize(u_eye-v_w),base=v_ck.rgb,em=vec3(0),c; int k=int(v_ss.w+.5); float seed=v_seed,day=1.-u_night,x=v_ck.a;
  float ne=max(dot(N,E),0.),fr=pow(1.-ne,5.),hh=clamp(v_l.y/max(v_ss.y,.01),0.,1.),inf=v_st.x,sh=v_st.y,al=v_st.z,dk=v_st.w,vv=vview(v_w.xz); bool side=abs(v_ln.y)<.5;
  float net=v_w.z>700.?step(u_cut*1.08,h11(seed*77.7+.13)*.6+.4*clamp((v_w.z-880.)/900.,0.,1.)+.001):1.;
  if(k==1){ float a=1.; if(x>.5) a=mix(.02,1.,smoothstep(.15,.6,u_night)); if(x>1.5&&x<2.5) a*=1.-smoothstep(0.,.10,u_cut*1.1-clamp((v_w.z-500.)/1600.,0.,1.)); if(x>2.5) a*=step(.5,fract(u_time*.45+seed)); a*=1.-dk*.97; o=vec4(fog(mix(base*a,base*a*.25,vv*step(.5,x))*(1.+al),v_w),1.); return; }
  if(k==13){ if(!side) discard; float A=v_ss.x/v_ss.y; vec2 q=vec2((v_l.x*sign(v_ln.z)+v_ss.x*.5)/v_ss.x,hh); if(v_ln.z<.5) discard; float a=texture(u_text,vec2(q.x,(x+1.-q.y)/16.)).r; if(a<.45) discard; o=vec4(fog(base*(mix(.75,1.6,u_night)*(1.-dk*.97)),v_w),1.); return; }
  if(k==12){ float n=noise(v_l.xy*.55+v_l.z*.3)*.5+noise(v_l.zy*1.7)*.2+hh*.35; if(n<u_open*1.12-.03) discard; if(u_open>0.) em+=COOL*2.2*smoothstep(.045,0.,n-u_open*1.12+.03); k=0; }
  float ao=mix(.62,1.,smoothstep(0.,16.,v_w.y)); vec3 lit=light(v_w,N,ao),R=reflect(-E,N); c=base*lit;
  if(k==0){
    bool fx=abs(v_ln.x)>.5; float W=fx?v_ss.z:v_ss.x,u=fx?v_l.z:v_l.x,edge=min(W*.5-abs(u),v_ss.y-v_l.y); vec3 vc=vec3(.0045,.0085,.0135);
    if(side&&x<4.5){
      float lob=step(v_w.y,4.6)*step(v_w.y-v_l.y,.5),fh=3.6; int st=int(x+.5); vec4 b; float cw,rn;
      if(st==0){cw=1.5;rn=3.;b=vec4(.035,.15,.965,.985);} else if(st==1){cw=3.4;rn=1.;b=vec4(.13,.26,.87,.90);} else if(st==2){cw=3.;rn=1.;b=vec4(.27,.27,.73,.80);} else if(st==3){cw=1.7;rn=3.;b=vec4(.025,.32,.975,.84);} else {cw=4.2;rn=1.;b=vec4(.14,.06,.86,.84);}
      if(lob>.5){fh=4.6;cw=2.3;rn=3.;b=vec4(.03,.02,.97,.80);}
      vec2 g=vec2((u+W*.5)/cw,v_l.y/fh),id=floor(g),f=fract(g),w=fwidth(g); float ww=max(w.x,w.y),far=smoothstep(.40,.95,ww),nearf=1.-smoothstep(.10,.30,ww);
      vec2 a=smoothstep(b.xy-w*.7,b.xy+w*.7,f)*(1.-smoothstep(b.zw-w*.7,b.zw+w*.7,f)); float m=mix(a.x*a.y,(b.z-b.x)*(b.w-b.y),far);
      vec2 rid=vec2(floor(id.x/rn),id.y)+(fx?vec2(31.*v_ln.x,7.):vec2(53.,11.*v_ln.z)); float r=h21(rid+seed*91.7),r2=h21(rid*1.7+seed*13.),fl=h21(vec2(id.y,seed*37.));
      float p0=clamp(u_lit*(.45+1.1*h11(seed*7.3))+.55*u_lit*step(.86,fl)+lob*.7,0.,.96)*smoothstep(-.1,.5,u_night)+.10*day,on=mix(step(r,p0),p0*.85,far)*(1.-dk)*net;
      vec3 lc=mix(vec3(1.,.72,.44),vec3(1.,.86,.68),smoothstep(.15,.7,r2)); lc=mix(lc,vec3(.84,.93,1.),step(.86,r2)); vec3 lamp=lc*on*(.72+.45*r2)*mix(.30,.78,u_night);
      float front=inf*1.25-hh+(h21(rid+seed*5.)-.5)*.22,mk=smoothstep(0.,.05,front)*step(.004,inf); lamp=mix(lamp,REDC*(.62+.55*step(.35,h21(rid+floor(u_time*1.3+r*9.))))*mix(2.3,1.,u_night),mk);
      vec3 amb=(u_amb*.16+u_sunc*.018)*(1.-u_vs),inner=lamp*.42+amb*.35;
      if(nearf>0.){ vec3 dl=normalize(v_ld),d=vec3(fx?dl.z:dl.x,dl.y,-(fx?v_ln.x*dl.x:v_ln.z*dl.z)); float rw=cw*rn,dep=lob>.5?9.:5.5; vec3 p=vec3(mod(u+W*.5,rw),f.y*fh,0.); vec3 q=room(p,d,vec3(rw,fh,dep),r2,lamp,amb);
        float bl=step(st==0?.80:.62,h21(id*vec2(1.,1.3)+seed*3.))*(1.-lob),lvl=1.-.75*h21(id+seed*41.); q=mix(q,(lamp*.62+amb*(1.6-1.1*u_night))*(.85+.15*step(.5,fract(v_l.y*9.)))*vec3(1.,.96,.88),bl*step(lvl,f.y)*step(.002,lvl)); inner=mix(inner,q,nearf); }
      if(st==1||st==2||st==4) inner*=mix(.45,1.,smoothstep(0.,.10,b.w-f.y+far)); 
      vec3 T=fx?vec3(0,0,1):vec3(1,0,0); T=normalize(T-N*dot(T,N)); vec2 pr=vec2(h21(id+3.1+seed),h21(id+7.7+seed))-.5; vec3 Nw=normalize(N+(T*pr.x+vec3(0,1,0)*pr.y)*.020*(1.-far)+T*(noise(vec2(u,v_l.y)*.35)-.5)*.012),Rw=reflect(-E,Nw);
      float F0=st==0?.17:st==3?.12:.07,F=F0+(1.-F0)*fr; vec3 rf=envc(Rw); float gs=smoothstep(.9986,.9997,dot(Rw,u_sun)); if(gs>0.) rf+=u_sunc*gs*22.*shade(v_w,N)*(1.-u_vs);
      vec3 tint=st==0?mix(vec3(.60,.74,.76),vec3(.70,.72,.74),h11(seed*3.1)):vec3(.86,.92,.92);
      vec3 wall=base; if(st==2){ vec2 br=vec2(u/.24+.5*step(.5,fract(v_l.y/.16)),v_l.y/.08); float bf=1.-smoothstep(.2,.7,fwidth(br.y)); wall*=mix(1.,.80+.35*h21(floor(br)),bf)*(1.-.18*bf*step(.86,fract(br.y))); }
      wall*=(.84+.26*fbm(vec2(u*.16,v_l.y*.05)+seed*9.))*(1.-.10*noise(vec2(u*1.7,v_l.y*.06+seed))); if(st!=0) wall*=1.-.16*(1.-smoothstep(0.,.02+w.y,abs(f.y-.02)))*(1.-far); if(st==0) wall=mix(wall*.55,vec3(.10,.12,.13),.5);
      if(st==4){ float rail=smoothstep(.02,.05,f.y)*(1.-smoothstep(.26,.29,f.y))*a.x; inner=mix(inner,(u_amb*.45+u_sunc*.05)*vec3(.7,.8,.8)+inner*.4,rail*.55); }
      c=mix(wall*lit,inner*tint*(1.-F)+rf*F,m); c*=1.-dk*.25; c=mix(c,c*vec3(.50,.085,.065),.88*smoothstep(0.,.05,inf*1.25-hh)*step(.004,inf)*(1.-u_night));
      /* the same wall in the VYREX view: thin floors, clear corners, and light only where something is wrong */
      if(vv>0.){ float ln=1.-smoothstep(.03,.03+w.y,min(f.y,1.-f.y)); ln*=1.-smoothstep(.25,.7,w.y); float ed=1.-smoothstep(.12,.12+fwidth(edge)*1.3,edge); vc+=COOL*(ln*.030+ed*.16+fr*.05+m*on*.012); vc+=REDC*mk*(m*(.26+.92*r2)+.06+ed*.7); vc+=vec3(1.,.62,.16)*al*(m*.42+.05+ed*.5); vc+=COOL*sh*(m*.16+ed*.4); }
    } else { c=base*(.72+.45*fbm(v_l.xz*.12+seed*7.+v_l.y*.1))*lit; c=mix(c,c*vec3(.62,.16,.13),.7*step(.3,inf)*(1.-u_night)); if(!side){ float q=min(v_ss.x*.5-abs(v_l.x),v_ss.z*.5-abs(v_l.z)),ed=1.-smoothstep(.12,.12+fwidth(q)*1.3,q); c*=1.-.25*(1.-smoothstep(.2,.5,q)); vc+=COOL*(ed*.20+.004)+REDC*inf*.10+vec3(1.,.62,.16)*al*.10; } else { float ed=1.-smoothstep(.1,.1+fwidth(edge)*1.3,edge); vc+=COOL*ed*.07; } }
    c=mix(c,vc,vv); em+=vband(v_w.xz)*(.25+.5*fr+.3*hh);
  }
  else if(k==4){
    float tw=1.15*hh,an=atan(v_l.z,v_l.x)-tw,q=an*2.5465,cs=abs(fract(q*.25+.5)-.5)*4.,wq=fwidth(v_l.y/4.2); float fl=fract(v_l.y/4.2),mu=abs(fract(q*4.)-.5),wm=clamp(fwidth(v_l.x)+fwidth(v_l.z),0.,3.)*.10;
    float ln=(1.-smoothstep(.03,.03+wq,min(fl,1.-fl)))*(1.-smoothstep(.3,.8,wq)),ml=smoothstep(.47-wm,.5,mu)*(1.-smoothstep(.10,.35,wm)); vec3 Nw=normalize(N+(vec3(h21(vec2(floor(q*4.),floor(v_l.y/4.2))),h21(vec2(floor(v_l.y/4.2),floor(q*4.)+9.)),.5)-.5)*.018); vec3 rf=envc(reflect(-E,Nw)); float F=.20+.80*fr;
    float r=h21(vec2(floor(q*2.),floor(v_l.y/4.2))+3.),fl2=h21(vec2(floor(v_l.y/4.2),5.)); vec3 inn=mix(vec3(.62,.82,1.),vec3(.92,.95,1.),fl2)*(.030+(.085+.050*fl2+.035*r)*mix(.35,1.,u_night)*(.72+.28*smoothstep(0.,.5,fl)))*(1.+u_chg*2.); float gs=smoothstep(.9986,.9997,dot(reflect(-E,Nw),u_sun)); rf+=u_sunc*gs*22.*(1.-u_vs);
    c=mix(inn*(1.-ln*.8),rf,F)*(1.-.35*ml)+vec3(.10,.11,.12)*ln*lit; float co=1.-smoothstep(.020,.034+wm*.25,abs(fract(an*.63662+.5)-.5)*.5); float cr=smoothstep(.945,.955,hh); vec3 W=vec3(.70,.92,1.);
    em+=W*co*(mix(.55,1.5,u_night)+u_chg*3.+1.2*pow(.5+.5*sin(v_l.y*.03-u_time*1.4),12.))+W*cr*(mix(.9,1.9,u_night)+u_chg*3.); c=mix(c,vec3(.008,.018,.028)+COOL*(ln*.10+fr*.25)+rf*.1,vv*.8); em+=vband(v_w.xz)*.2; }
  else if(k==5){ float e=length(v_ln),a=cut(v_l,e,seed); if(a<(u_flip<0.?.5:.06)) discard; bool wood=e>1.5; vec3 q=(v_l/v_ss.xyz-vec3(0.,.66,0.))/vec3(.46,.36,.46); float dc=clamp(length(q),0.,1.),n=noise(v_l.xz*5.+v_l.y*4.+seed*20.),tr=pow(max(dot(-E,u_sun),0.),2.)*.55+.10,sd=shade(v_w,N);
    vec3 al2=wood?vec3(.075,.060,.048)*(.7+.6*n):base*(.62+.75*n)*(.45+.55*dc)*(.78+.22*q.y); vec3 M=wood?N:normalize(N+vec3(0,.25,0)); float nl=max(dot(M,u_sun)*.8+.2,0.); c=al2*((u_amb*(.66+.34*M.y)+u_sunc*.05)*(.30+.70*dc)+u_sunc*nl*sd+lamps(v_w,M)+LAMP*u_night*.26*exp(-max(v_w.y-2.,0.)*.16)*(1.-u_vs)+u_flash*vec3(.6,.7,.9)); if(!wood) c+=base*vec3(.75,.78,.30)*u_sunc*tr*sd*dc;
    c=mix(c,vec3(.004,.009,.012)+COOL*.010*dc,vv); c+=rings(v_w)*.05; o=vec4(fog(c,v_w),u_flip<0.?1.:a); return; }
  else if(k==6||k==3){ float F=.05+.95*fr; c=base*lit*(k==6?.85:1.)+envc(R)*F*(k==6?.9:.35)+u_sunc*pow(max(dot(R,u_sun),0.),k==6?220.:40.)*(k==6?3.:.4)*shade(v_w,N); if(k==3) em+=base*vec3(.80,.90,1.)*u_night*.42*x*net*(1.-smoothstep(0.,.12,u_cut)); c=mix(c,vec3(.006,.012,.018)+COOL*(fr*.4+.03)+REDC*al*(.55+.9*fr),vv); em+=base*al*.0; }
  else if(k==7){ c=base*(lamps(v_w,N)*1.2+u_amb*.5+vec3(.70,.95,1.20)*x*(1.5+.5*N.y+.4*abs(N.z)))+base*u_flash*.2; em+=base*al; }
  else if(k==8){ float s=step(.5,fract((v_l.y+v_l.x)*.55)); c=mix(vec3(.75,.74,.72),vec3(.62,.05,.035),s)*lit; em+=REDC*al*.6; }
  else if(k==14){ float w=max(fwidth(v_w.x),fwidth(v_w.z)*.5),ax=abs(v_w.x); vec3 tar=vec3(.055,.056,.060)*(.8+.35*fbm(v_w.xz*.5)); if(v_ln.y>.5){ float d1=(1.-smoothstep(.07,.10+w,abs(ax-7.5)))*step(.45,fract(v_w.z/9.)),d2=1.-smoothstep(.07,.10+w,abs(ax-12.4))+1.-smoothstep(.07,.10+w,abs(ax-3.1)); tar+=vec3(.42)*(d1+d2)*(1.-smoothstep(.4,1.6,w)); c=tar*(lit+LAMP*u_night*.55*exp(-pow((ax-12.)*.16,2.))*(.35+.65*exp(-pow((mod(v_w.z+10.,20.)-10.)*.16,2.)))*(1.-smoothstep(0.,.1,u_cut))); c+=envc(vec3(R.x,abs(R.y),R.z))*(.02+.5*fr)*(.25+u_wet); } else c=vec3(.34,.34,.33)*lit;
    c=mix(c,vec3(.005,.010,.015)+COOL*.05*(1.-smoothstep(.3,.5+w,abs(ax-3.1)))+REDC*al,vv); em+=vband(v_w.xz)*.4; }
  else if(k==10){ vec4 bd=x>12.5?u_board[1]:x>11.5?u_board[0]:u_board[2]; float H=v_ss.y; vec3 col=bd.yzw; if(side&&((v_ss.x>v_ss.z)==(abs(v_ln.z)>.5))){ float u=abs(v_ln.x)>.5?v_l.z*sign(-v_ln.x):v_l.x*sign(v_ln.z),W=max(v_ss.x,v_ss.z); vec2 q=vec2(u/W+.5,hh); float row=bd.x>.5?bd.x-1.:x,A=W/H,B=u_wide[int(row)],s=min(A*.86/B,.62),t=0.; vec2 z=vec2((q.x-.5)*A/(B*s)+.5,(q.y-.5)/s+.5); if(z.x>0.&&z.x<1.&&z.y>0.&&z.y<1.) t=texture(u_text,vec2(z.x,(row+1.-z.y)/16.)).r;
      vec2 px=vec2(u,v_l.y)*5.,fp=abs(fract(px)-.5); float dots=mix(1.-smoothstep(.30,.48,max(fp.x,fp.y)),.7,smoothstep(.10,.32,fwidth(px.x))); vec3 bg=bd.x>.5?col*.022:mix(vec3(.02,.05,.09),vec3(.05,.10,.14),q.y); em+=(bg+(bd.x>.5?col*1.2+.25:vec3(.75,.85,.95))*t)*dots*mix(1.7,1.,u_night)*(1.-dk*step(bd.x,.5)); c=vec3(.01)*lit; } else c=vec3(.05)*lit; }
  else if(k==11){ c=base*(.78+.40*fbm(v_l.xz*.25+v_l.y*.3+seed))*lit; c=mix(c,vec3(.006,.011,.016)+COOL*fr*.08,vv); em+=vband(v_w.xz)*.2; }
  else { c=mix(c,vec3(.006,.011,.016)+COOL*fr*.08+REDC*al,vv); em+=base*al*(1.-vv); }
  c+=em+rings(v_w)*(.05+.25*fr); o=vec4(fog(c,v_w),1.);
}`;
/* the land: streets, pavements, lawns and squares are computed, so every line stays sharp */
const VS_LAND = HEAD + `layout(location=0) in vec3 a_pos; layout(location=1) in vec3 a_nrm; uniform mat4 u_vp; uniform float u_flip,u_mir; out vec3 v_w; void main(){ v_w=a_pos; gl_Position=u_vp*vec4(a_pos.x,u_flip<0.?2.*u_mir-a_pos.y:a_pos.y,a_pos.z,1.); }`;
const FS_LAND = HEAD + BIG + `
in vec3 v_w; uniform sampler2D u_refl,u_map,u_state; uniform vec2 u_res; uniform float u_mirror; out vec4 o;
float ban(float x,float w){return 1.-smoothstep(0.,w,x);}
void main(){
  if(u_flip<0.&&v_w.y<u_mir+.5) discard;
  vec2 p=v_w.xz; vec3 E=normalize(u_eye-v_w),N=vec3(0,1,0); float w=max(fwidth(p.x),fwidth(p.y)),r=length(p),day=1.-u_night,far=smoothstep(1.5,7.,w);
  vec2 a=vec2(abs(mod(p.x+55.,110.)-55.),abs(mod(p.y,110.)-55.)); ivec2 bl=ivec2(floor(p.x/110.)+32.,floor((p.y+55.)/110.)+32.); float ty=max(bl.x,bl.y)<64&&min(bl.x,bl.y)>=0?floor(texelFetch(u_map,bl,0).r*255.+.5):1.;
  float park=step(abs(p.x),220.)*step(abs(p.y),165.),main_=step(abs(p.x),30.)*step(165.,p.y); vec2 hw=vec2(mix(7.,13.5,main_),7.);
  float inp=step(abs(p.x),212.9)*step(abs(p.y),157.9),sx=(1.-smoothstep(hw.x-w*.5,hw.x+w*.5,a.x))*(1.-inp),sz=(1.-smoothstep(hw.y-w*.5,hw.y+w*.5,a.y))*(1.-inp),shore=step(505.,p.y)*step(p.y,915.); sx*=1.-shore*(1.-main_); sz*=1.-shore;
  float road=max(sx,sz),kerb=min(a.x-hw.x,a.y-hw.y),walk=(1.-smoothstep(5.-w,5.+w,min(a.x-hw.x,a.y-hw.y)))*(1.-road)*(1.-inp);
  float n=fbm(p*.045),n2=fbm(p*.31),fine=mix(noise(p*3.1),.5,smoothstep(.2,1.,w));
  vec3 tar=vec3(.052,.053,.057)*(.72+.5*n2+.15*fine),pave=vec3(.27,.26,.245)*(.86+.22*n2),lawn=mix(vec3(.045,.063,.024),vec3(.084,.090,.041),n*.8+.3*fine-.1)*(.75+.5*n2)*(1.+(noise(p*17.)-.5)*.7*(1.-smoothstep(.04,.22,w))),plaza=vec3(.30,.285,.26)*(.84+.25*n2);
  { vec2 t=abs(fract(p/1.2)-.5); float j=(1.-smoothstep(.0,.03+w,.5-max(t.x,t.y)))*(1.-smoothstep(.15,.6,w)); pave*=1.-.22*j; t=abs(fract(p/3.)-.5); plaza*=1.-.2*(1.-smoothstep(0.,.02+w*.4,.5-max(t.x,t.y)))*(1.-smoothstep(.5,1.6,w)); }
  vec3 al=ty<.5?plaza:ty<1.5?lawn:ty<2.5?tar*1.4:lawn; float wat=0.;
  if(inp>.5){ al=lawn; float an=atan(p.y,p.x),path=max(ban(abs(p.x)-4.5,w+.2)*step(40.,abs(p.y)),ban(abs(p.y)-4.5,w+.2)*step(40.,abs(p.x))); path=max(path,ban(abs(r-104.)-3.,w+.2)); path=max(path,ban(abs(abs(p.x)-abs(p.y)*1.24)-2.4,w+.2)*step(104.,r)); path=max(path,1.-smoothstep(64.-w,64.+w,r)); al=mix(al,plaza*1.05,path); wat=smoothstep(27.-w,27.+w,r)*(1.-smoothstep(54.-w,54.+w,r))*(1.-ban(abs(p.x)-4.5,w+.1))*(1.-ban(abs(p.y)-4.5,w+.1)); float rim=ban(abs(r-54.6)-.6,w+.1)+ban(abs(r-26.4)-.6,w+.1); al=mix(al,vec3(.42,.41,.39),clamp(rim,0.,1.)); }
  if(main_>.5){ float med=1.-smoothstep(2.6-w*.5,2.6+w*.5,a.x); road*=1.-med*step(p.y,505.); al=mix(al,lawn,med); }
  al=mix(al,pave,walk); if(shore>.5&&main_<.5) al=pave*.95; al=mix(al,tar,road);
  float vis=1.-smoothstep(.35,1.4,w),l=0.; if(vis>0.&&road>0.){ float wx=.075+w*.5; if(main_<.5) l+=sx*(1.-sz)*(ban(abs(a.x-.18)-.06,wx)+ban(abs(a.x-3.5)-.06,wx)*step(.55,fract(p.y/8.)))*step(12.5,abs(mod(p.y,110.)-55.)); else l+=sx*(1.-sz)*(ban(abs(a.x-7.5)-.07,wx)*step(.45,fract(p.y/9.))+ban(abs(a.x-3.1)-.07,wx)+ban(abs(a.x-12.6)-.07,wx));
    l+=sz*(1.-sx)*(ban(abs(a.y-.18)-.06,wx)+ban(abs(a.y-3.5)-.06,wx)*step(.55,fract(p.x/8.)))*step(hw.x+5.5,a.x); float zx=ban(abs(a.y-hw.y-2.6)-1.5,w)*sx*step(.5,fract(p.x/1.1)),zz=ban(abs(a.x-hw.x-2.6)-1.5,w)*sz*step(.5,fract(p.y/1.1)); l+=(zx*(1.-sz)+zz*(1.-sx)); al=mix(al,vec3(.50,.49,.46),clamp(l,0.,1.)*vis*.8); }
  if(road<.5&&walk>.5) al*=1.-.35*ban(abs(kerb-.15)-.12,w);
  /* light of the street lamps: three on every side of a block */
  vec2 q=vec2(a.x-hw.x-1.,mod(p.y+18.333,36.667)-18.333),q2=vec2(a.y-hw.y-1.,mod(p.x+55.+18.333,36.667)-18.333); float pool=exp(-dot(q,q)*.010)*(1.-inp)+exp(-dot(q2,q2)*.010)*(1.-inp); pool=mix(pool,.55*max(road,walk),far)*(1.-shore*.6); pool+=inp*(exp(-pow((r-104.)*.11,2.))*.55+exp(-pow((r-60.)*.10,2.))*.5);
  vec2 uv=p/${SIZE}.+.5; vec4 st=max(abs(p.x),abs(p.y))<${SIZE / 2}.?texture(u_state,uv):vec4(0); float net=p.y>700.?1.-smoothstep(0.,.10,u_cut*1.1-clamp((p.y-500.)/1600.,0.,1.)):1.;
  vec3 lit=light(v_w,N,1.)+LAMP*pool*.62*u_night*(1.-st.a*.95)*net; vec3 c=al*lit;
  float wet=u_wet*(road*(.35+.75*smoothstep(.35,.62,n2))+walk*.35+step(ty,.5)*(1.-road)*.35),F=pow(1.-max(E.y,0.),5.); vec3 NN=normalize(vec3((noise(p*1.1)-.5)*.05,1.,(noise(p*1.1+9.)-.5)*.05));
  if(wat>0.){ vec2 s=p*.55; NN=normalize(vec3((noise(s+u_time*.35)-.5)*.030+(noise(s*3.-u_time*.5)-.5)*.012,1.,(noise(s+7.-u_time*.3)-.5)*.030)); }
  if(max(wet,wat)>.01||road>.5){ vec3 RR=reflect(-E,NN),s=envc(vec3(RR.x,max(abs(RR.y),.04),RR.z)); if(u_mirror>0.&&u_flip>0.&&u_mir>-1.&&max(wet,wat)>.02){ vec2 k=gl_FragCoord.xy/u_res+NN.xz*vec2(.35,.7); vec4 t=vec4(0); for(int i=0;i<4;i++) t+=texture(u_refl,k+vec2(0.,-float(i)*.010)*(1.-wat)*(.4+fine)); t*=.25; s=mix(s,min(t.rgb,vec3(7.)),t.a*max(wat,smoothstep(.02,.12,wet))); }
    c=mix(c+s*(.03+.75*F)*max(wet,road*.09),mix(vec3(.010,.022,.026)*(u_amb+u_sunc*.2),s,.10+.88*F),wat); }
  float vv=vview(p); if(vv>0.){ float in1=step(max(abs(p.x),abs(p.y)),700.),ca=(ban(a.x-.35,w)*sx+ban(a.y-.35,w)*sz)*(1.-shore*(1.-main_)),soft=(exp(-a.x*.30)*sx+exp(-a.y*.30)*sz); float id=floor((p.x+55.)/110.)*7.+floor(p.y/110.)*13.; float pu=pow(.5+.5*sin(p.y*.045-u_time*2.2+id),40.)*sx+pow(.5+.5*sin(p.x*.045+u_time*2.0+id),40.)*sz;
    vec3 v=vec3(.0040,.0070,.0105)+vec3(.004,.007,.010)*step(ty,.5)+COOL*(ca*.11+soft*.012+pu*(ca*.9+soft*.10))*(1.-st.r); v+=COOL*.010*ban(abs(kerb)-.1,w+.1)*(1.-inp); v+=REDC*st.r*(ca*2.6+soft*.42+.05); v+=COOL*st.g*.02; if(wat>0.) v=mix(v,c*.12,wat); c=mix(c,v,vv); }
  c+=vband(p)*.8+rings(v_w)*.45; o=vec4(fog(c,v_w),1.);
}`;
const FS_SEA = HEAD + BIG + `
in vec3 v_w; uniform sampler2D u_refl; uniform vec2 u_res; uniform float u_mirror,u_storm; out vec4 o;
void main(){ vec2 p=v_w.xz; vec3 E=u_eye-v_w; float l=length(E),t=u_time; E/=l; vec2 q=p*vec2(.045,.075),d=vec2(0); float A=1.; for(int i=0;i<4;i++){ vec2 s=vec2(t*.20,-t*.13)*(1.+float(i)*.7); float n0=noise(q+s); d+=vec2(noise(q+s+vec2(.3,0))-n0,noise(q+s+vec2(0,.3))-n0)*A; q=mat2(1.6,1.2,-1.2,1.6)*q*1.25; A*=.72; }
  float calm=1./(1.+l*.0022); vec3 N=normalize(vec3(d.x*(.20+u_storm*.45)*calm,1.,d.y*(.26+u_storm*.55)*calm)),R=reflect(-E,N); R.y=max(abs(R.y),.02); vec3 s=envc(R);
  if(u_mirror>0.&&u_mir<-1.){ vec2 k=gl_FragCoord.xy/u_res+N.xz*vec2(.35,.95); vec4 a=texture(u_refl,k),b=texture(u_refl,k+vec2(0.,-.012)),c=texture(u_refl,k+vec2(0.,-.026)); a=(a+b+c)/3.; s=mix(s,min(a.rgb,vec3(9.)),a.a); }
  float F=.025+.975*pow(1.-max(dot(N,E),0.),5.); vec3 deep=mix(vec3(.014,.026,.028),vec3(.020,.040,.042),noise(p*.01))*(u_amb*1.6+u_sunc*.35),c=mix(deep,s,F)+u_sunc*pow(max(dot(R,u_sun),0.),420.)*7.*shade(v_w,vec3(0,1,0))*(1.-u_vs);
  float vv=vview(p); c=mix(c,vec3(.003,.006,.010)+s*F*.35,vv); c+=vband(p)*.5+rings(v_w)*.2; o=vec4(fog(c,v_w),1.); }`;
const FS_SKY8 = HEAD + BIG + `
in vec2 v; uniform vec3 u_f,u_r,u_u; uniform vec2 u_tan,u_side; out vec4 o;
void main(){ vec2 q=v*2.-1.; q-=u_side; vec3 d=normalize(u_f+u_r*q.x*u_tan.x+u_u*q.y*u_tan.y); float y=d.y; vec3 c=skyc(vec3(d.x,max(y,0.)*.98+.018*exp(-max(y,0.)*30.),d.z)); float k=1.-u_vs;
  if(y>-.01){
    if(u_night>.05){ vec3 g=floor(d*240.),sf=fract(d*240.)-.5; float s=h21(g.xy+g.z*37.),t=h21(g.yz+g.x*11.); c+=vec3(.85,.92,1.)*step(.9972,s)*exp(-dot(sf,sf)*70.)*(.10+.9*t*t*t)*smoothstep(.05,.45,y)*u_night*(1.-u_cloud)*k; vec3 M=normalize(vec3(-.42,.36,-.83)); float m=dot(d,M); vec2 h=vec2(dot(d,normalize(cross(M,vec3(0,1,0)))),d.y-M.y)*95.; c+=(vec3(1.35,1.38,1.42)*(.55+.45*fbm(h*2.2+4.))*smoothstep(.99990,.99992,m)+vec3(.10,.13,.19)*(pow(max(m,0.),900.)*.9+pow(max(m,0.),60.)*.16))*u_night*(1.-u_cloud*.8)*k; }
    { float q=max(dot(d,u_sun),0.); c+=u_glow*vec3(1.,.80,.50)*(smoothstep(.99955,.99995,q)*8.+pow(q,1400.)*2.2)*(1.-u_night)*(1.-u_cloud*.7)*k; }
    vec2 p=d.xz/(max(y,0.)+.13)*1.05+u_time*vec2(.0045,.0020); float n=fbm(p)+.16*fbm(p*4.7+3.)-.08,n2=fbm(p+normalize(u_sun.xz+1e-4)*.20)+.16*fbm(p*4.7+3.+normalize(u_sun.xz+1e-4)*.5)-.08,cv=smoothstep(.56-u_cloud*.46,.90-u_cloud*.36,n),th=clamp((n-.45)*2.2,0.,1.);
    float bk=pow(max(dot(d,u_sun),0.),5.); vec3 lt=u_hz*.62+u_amb*.55+(u_sunc*.23+u_glow*.42)*clamp(.42+(n-n2)*3.4,0.,1.4)*(1.-th*.35)+u_glow*bk*(1.-th)*.9; lt=mix(lt,(u_hz*.40+u_amb*.35),u_cloud*th*.85); c=mix(c,lt+u_flash*vec3(.6,.7,.95)*n,cv*smoothstep(.0,.13,y)*.90*k);
  }
  o=vec4(c,1.); }`;
/* cars: x y z yaw, colour and brake light; the mesh is a sedan of 4.4 metres */
const VS_CAR8 = HEAD + `layout(location=0) in vec3 a_pos; layout(location=1) in vec3 a_nrm; layout(location=2) in vec4 i_a; layout(location=3) in vec4 i_b; uniform mat4 u_vp; uniform float u_flip,u_mir; out vec3 v_w,v_n,v_l,v_ln; flat out vec4 v_c;
void main(){ float c=cos(i_a.w),s=sin(i_a.w); v_l=a_pos; v_ln=a_nrm; v_c=i_b; v_w=vec3(c*a_pos.x+s*a_pos.z,a_pos.y,-s*a_pos.x+c*a_pos.z)+i_a.xyz; v_n=vec3(c*a_nrm.x+s*a_nrm.z,a_nrm.y,-s*a_nrm.x+c*a_nrm.z); gl_Position=u_vp*vec4(v_w.x,u_flip<0.?2.*u_mir-v_w.y:v_w.y,v_w.z,1.); }`;
const FS_CAR8 = HEAD + BIG + `in vec3 v_w,v_n,v_l,v_ln; flat in vec4 v_c; out vec4 o;
void main(){ vec3 N=normalize(v_n),E=normalize(u_eye-v_w),R=reflect(-E,N); float ne=max(dot(N,E),0.),F=.05+.95*pow(1.-ne,5.),bad=step(1.5,v_c.a),br=fract(v_c.a); vec3 lit=light(v_w,N,.75),base=v_c.rgb,em=vec3(0); float z=abs(v_l.z),ax=abs(v_l.x); bool glass=(abs(v_ln.z)>.24&&v_l.y>1.015&&v_l.y<1.40&&ax<.60&&v_ln.y<.97)||(abs(v_ln.x)>.45&&v_l.y>.985&&v_l.y<1.345&&v_l.z>-1.42&&v_l.z<.86&&abs(v_l.z+.28)>.045&&v_l.y<1.345-max(v_l.z-.35,0.)*.55);
  float whl=length(vec2(z-1.36,v_l.y-.33)); if(ax>.915||(ax>.62&&whl<.335)) { base=whl<.20?vec3(.30):vec3(.014); F=whl<.20?.05:0.; glass=false; } else if(ax>.70&&whl<.41){ base=vec3(.008); F=0.; } else if(v_l.y<.30) { base=vec3(.015); F=0.; } if(glass){ base=vec3(.010,.013,.015); F=.10+.90*pow(1.-ne,5.); }
  vec3 c=base*lit+envc(R)*F+u_sunc*pow(max(dot(R,u_sun),0.),260.)*4.*shade(v_w,N); float hl=step(.42,ax)*step(ax,.80)*step(.56,v_l.y)*step(v_l.y,v_l.z>0.?.72:.84); if(v_ln.z>.35) em+=vec3(1.,.93,.80)*hl*mix(.7,3.2,u_night); if(v_ln.z<-.35) em+=vec3(1.,.035,.02)*hl*(mix(.25,1.3,u_night)+br*2.6);
  float vv=vview(v_w.xz); c=mix(c,vec3(.006,.012,.018)+mix(COOL*.16,REDC*1.3,bad),vv); em*=1.-vv*.7; o=vec4(fog(c+em,v_w),1.); }`;
const VS_MAN = HEAD + `layout(location=0) in vec3 a_pos; layout(location=1) in vec3 a_nrm; layout(location=2) in vec4 i_a; layout(location=3) in vec4 i_b; uniform mat4 u_vp; uniform float u_flip,u_mir; out vec3 v_w,v_n,v_l; flat out vec4 v_c;
void main(){ vec3 p=a_pos,n=a_nrm; float w=sin(i_b.a*4.6),sd=sign(p.x); if(p.y<.87&&abs(p.x)<.19) p.z+=w*sd*(.87-p.y)*.30; if(abs(p.x)>.195&&p.y>.7) p.z-=w*sd*(1.42-p.y)*.26; p.y+=abs(cos(i_b.a*4.6))*.03; float c=cos(i_a.w),s=sin(i_a.w); v_l=a_pos; v_c=i_b; v_w=vec3(c*p.x+s*p.z,p.y,-s*p.x+c*p.z)+i_a.xyz; v_n=vec3(c*n.x+s*n.z,n.y,-s*n.x+c*n.z); gl_Position=u_vp*vec4(v_w.x,u_flip<0.?2.*u_mir-v_w.y:v_w.y,v_w.z,1.); }`;
const FS_MAN = HEAD + BIG + `in vec3 v_w,v_n,v_l; flat in vec4 v_c; out vec4 o; void main(){ vec3 N=normalize(v_n),b=v_l.y>1.70?vec3(.02):v_l.y>1.45?vec3(.30,.19,.13):v_l.y<.85&&abs(v_l.x)<.19?mix(vec3(.045,.05,.065),v_c.rgb,step(.5,fract(v_c.r*37.))):v_c.rgb; vec3 c=b*light(v_w,N,.6+.25*v_l.y); c=mix(c,vec3(.006,.012,.018)+COOL*.05,vview(v_w.xz)); o=vec4(fog(c,v_w),1.); }`;
const VS_POOL = HEAD + `layout(location=0) in vec2 a; layout(location=2) in vec4 i_a; layout(location=3) in vec4 i_b; uniform mat4 u_vp; out vec2 v; void main(){ v=a; float c=cos(i_a.w),s=sin(i_a.w); vec3 p=vec3(a.x*3.4,.07,2.+(a.y*.5+.5)*17.); p=vec3(c*p.x+s*p.z,p.y,-s*p.x+c*p.z)+i_a.xyz; gl_Position=u_vp*vec4(p,1.); }`;
const FS_POOL = HEAD + `in vec2 v; uniform float u_night,u_vs; out vec4 o; void main(){ float y=v.y*.5+.5,x=v.x/(.35+.65*y); o=vec4(vec3(1.,.90,.72)*exp(-min(x*x*3.,60.))*smoothstep(0.,.12,y)*pow(max(1.-y,0.),1.6)*.17*u_night*(1.-u_vs),1.); }`;
/* a wall of light around a building that was cut off: a clear line on the ground that fades upwards */
const VS_FENCE = HEAD + `layout(location=0) in vec3 a_pos; layout(location=1) in vec3 a_nrm; uniform mat4 u_vp; uniform vec4 u_d,u_e; out vec3 v; out vec3 v_n; out vec3 v_w; void main(){ v=a_pos; v_n=a_nrm; v_w=vec3(a_pos.x*u_d.z,a_pos.y*u_e.x,a_pos.z*u_d.w)+vec3(u_d.x,u_e.w,u_d.y); gl_Position=u_vp*vec4(v_w,1.); }`;
const FS_FENCE = HEAD + `in vec3 v,v_n,v_w; uniform vec4 u_d,u_e; uniform vec3 u_col; uniform float u_time; out vec4 o; void main(){ if(abs(v_n.y)>.5) discard; float h=v.y*u_e.x,on=u_e.y,x=abs(v_n.x)>.5?v_w.z:v_w.x,top=on*u_e.x; if(h>top) discard; float w=fwidth(h),base=exp(-h*.9)*1.8+exp(-h*.10)*.18,line=(1.-smoothstep(.02,.03+fwidth(x)*.6,abs(fract(x*.25)-.5)))*.05*(1.-smoothstep(.4,1.2,fwidth(x))),front=exp(-abs(top-h)*.8)*step(on,.995)*1.6,sc=exp(-pow((fract(h/u_e.x-u_time*.16)-.5)*14.,2.))*.05; o=vec4(u_col*(base+(line+sc+.030)*(1.-.6*v.y)+front)*u_e.z,1.); }`;
const VS_DOT8 = HEAD + `layout(location=0) in vec4 a; layout(location=1) in vec4 b; uniform mat4 u_vp; uniform float u_flip,u_px,u_mir; out vec4 v; void main(){ gl_Position=u_vp*vec4(a.x,u_flip<0.?2.*u_mir-a.y:a.y,a.z,1.); float s=u_px*a.w/gl_Position.w; gl_PointSize=clamp(s,1.6,180.); v=vec4(b.rgb,b.a*min(1.,s*s/2.56+.12)); }`;
const FS_DOT8 = HEAD + `in vec4 v; out vec4 o; void main(){ vec2 q=gl_PointCoord*2.-1.; float d=dot(q,q); if(d>1.)discard; float a=1.-d; o=vec4(v.rgb*v.a*(a*a*a*.5+exp(-d*14.)*.9),1.); }`;
const VS_BEAM8 = HEAD + `layout(location=0) in vec3 a; layout(location=1) in vec4 c; layout(location=2) in vec3 t; uniform mat4 u_vp; out vec4 v; out vec3 q; void main(){ gl_Position=u_vp*vec4(a,1.); v=c; q=t; }`;
const FS_BEAM8 = HEAD + `in vec4 v; in vec3 q; uniform float u_time; out vec4 o; void main(){ float x=abs(q.y),core=exp(-x*x*70.),halo=exp(-x*x*5.)*.10*(1.-x),f=q.z==0.?1.:.30+1.5*pow(.5+.5*sin(q.x*.22-u_time*q.z),10.); o=vec4((v.rgb*halo+mix(v.rgb,vec3(1.),.35)*core)*f*v.a,1.); }`;
const VS_RAIN = HEAD + `layout(location=0) in vec4 a; uniform mat4 u_vp; uniform vec3 u_eye; uniform float u_time; out float v; void main(){ vec3 B=vec3(60.,40.,60.),w=vec3(3.,-19.,2.),p=a.xyz*B+w*u_time*(.85+.3*fract(a.x*77.)); p=mod(p-u_eye,B)-B*.5; vec3 q=u_eye+p-w*a.w*.045; v=(1.-a.w*.6)*smoothstep(1.,6.,length(p))*smoothstep(30.,12.,length(p)); gl_Position=u_vp*vec4(q,1.); }`;
const FS_RAIN = HEAD + `in float v; uniform vec4 u_tint; out vec4 o; void main(){ o=vec4(u_tint.rgb*v*u_tint.a,1.); }`;
/* contact shading: how much of the sky each point can really see */
const FS_AO = HEAD + `in vec2 v; uniform highp sampler2D u_depth; uniform vec2 u_tan,u_side,u_px; out vec4 o; float h(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
vec3 at(vec2 u){u=(floor(u/u_px)+.5)*u_px;float z=texture(u_depth,u).r*2.-1.;z=${2 * NEAR * END}./(${END + NEAR}.-z*${END - NEAR}.);return vec3(((u*2.-1.)-u_side)*u_tan*z,z);}
void main(){ vec2 m=v+u_px*.25; vec3 P=at(m); if(P.z>1800.){o=vec4(1.);return;} vec3 a=at(m+vec2(u_px.x,0.))-P,b=P-at(m-vec2(u_px.x,0.)),c=at(m+vec2(0.,u_px.y))-P,d=P-at(m-vec2(0.,u_px.y)); vec3 X=abs(a.z)<abs(b.z)?a:b,Y=abs(c.z)<abs(d.z)?c:d,N=normalize(cross(X,Y)); if(dot(N,P)>0.)N=-N;
  float R=clamp(P.z*.05,2.5,14.),k=R/(P.z*u_tan.y*2.),s=0.,r0=h(gl_FragCoord.xy)*6.2832; k=min(k,.10); for(int i=0;i<14;i++){ float f=(float(i)+.5)/14.,g=r0+float(i)*2.39996; vec2 q=vec2(cos(g)*u_tan.y/u_tan.x,sin(g))*k*f; vec3 D=at(m+q)-P; float l=length(D); s+=max(dot(N,D)/max(l,1e-3)-.12,0.)*(1.-smoothstep(R*.5,R*1.6,l)); }
  o=vec4(clamp(1.-s/14.*1.9,0.,1.)); }`;
const FS_DOWN8 = HEAD + `in vec2 v; uniform sampler2D u_t; uniform vec2 u_px; uniform vec3 u_first; out vec4 o; vec3 s(float x,float y){return texture(u_t,v+u_px*vec2(x,y)).rgb;}
void main(){ vec3 a=s(-2.,2.),b=s(0.,2.),c=s(2.,2.),d=s(-2.,0.),e=s(0.,0.),f=s(2.,0.),g=s(-2.,-2.),h=s(0.,-2.),i=s(2.,-2.),j=s(-1.,1.),k=s(1.,1.),l=s(-1.,-1.),m=s(1.,-1.); vec3 r=e*.125+(a+c+g+i)*.03125+(b+d+f+h)*.0625+(j+k+l+m)*.125; if(u_first.x>.5){ r=min(r*u_first.y,vec3(12.)); float q=max(max(r.r,r.g),r.b); r*=smoothstep(.9,2.6,q); } o=vec4(max(r,0.),1.); }`;
/* the last step works like a camera: exposure, light shafts, a film curve that keeps bright lights soft, a little grain */
const FS_FINAL8 = HEAD + `in vec2 v; uniform sampler2D u_t,u_b,u_ao; uniform float u_time,u_threat,u_fade,u_white,u_sat,u_exp,u_aok,u_blur; uniform vec2 u_px; uniform vec3 u_sp,u_rayc; out vec4 o;
float h(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
vec3 agx(vec3 c){ c=mat3(.842479062253094,.0423282422610123,.0423756549057051,.0784335999999992,.878468636469772,.0784336,.0792237451477643,.0791661274605434,.879142973793104)*max(c,1e-6); c=(clamp(log2(c),-12.47393,4.026069)+12.47393)/16.5; vec3 a=c*c,b=a*a; c=15.5*b*a-40.14*b*c+31.96*b-6.868*a*c+.4298*a+.1191*c-.00232;
  c=pow(max(c,0.),vec3(1.36)); float m=dot(c,vec3(.2126,.7152,.0722)); c=m+(c-m)*1.34; return mat3(1.19687900512017,-.0528968517574562,-.0529716355144438,-.0980208811401368,1.15190312990417,-.0980434501171241,-.0990297440797205,-.0989611768448433,1.15107367264116)*c; }
void main(){ vec2 q=v-.5; vec3 c=texture(u_t,v).rgb; if(u_blur>.003){ vec3 s=c; for(int i=1;i<8;i++) s+=texture(u_t,v-q*float(i)*.012*u_blur).rgb; c=s*.125; }
  if(u_aok>0.){ vec2 p=u_px*1.0; float a=(texture(u_ao,v+p).r+texture(u_ao,v-p).r+texture(u_ao,v+vec2(p.x,-p.y)).r+texture(u_ao,v+vec2(-p.x,p.y)).r)*.25; c*=mix(1.,a,u_aok*(1.-smoothstep(.5,2.,max(c.r,max(c.g,c.b))*u_exp))); }
  c*=u_exp; c+=texture(u_b,v).rgb*.17; if(u_sp.z>.001){ vec2 d=(u_sp.xy-v)*.055; vec3 s=vec3(0); float k=1.; vec2 u=v+d*h(gl_FragCoord.xy+fract(u_time)); for(int i=0;i<16;i++){ s+=min(texture(u_b,u).rgb,vec3(3.))*k; u+=d; k*=.90; } c+=s*u_rayc*u_sp.z*.022; }
  c+=u_white; c=clamp(agx(c),0.,1.); float l=dot(c,vec3(.3,.6,.1)); c=mix(vec3(l),c,u_sat); c*=1.-dot(q,q)*.42; c=mix(c,c*vec3(1.04,.90,.88),u_threat*dot(q,q)*1.6); c+=(h(gl_FragCoord.xy+fract(u_time)*61.)-.5)*.016; o=vec4(c*u_fade,1.); }`;

const NOLENS = new Float32Array(36), FIX = 16, MOVE = 20, ROOM = { box: 700, pillar: 260, ball: 160 };
/* turning: quaternions as [x, y, z, w] */
const Q = VC.Q = {
  id: [0, 0, 0, 1], axis: (a, r) => { const s = Math.sin(r / 2); return [a[0] * s, a[1] * s, a[2] * s, Math.cos(r / 2)]; }, yaw: r => [0, Math.sin(r / 2), 0, Math.cos(r / 2)],
  mul: (a, b) => [a[3] * b[0] + a[0] * b[3] + a[1] * b[2] - a[2] * b[1], a[3] * b[1] - a[0] * b[2] + a[1] * b[3] + a[2] * b[0], a[3] * b[2] + a[0] * b[1] - a[1] * b[0] + a[2] * b[3], a[3] * b[3] - a[0] * b[0] - a[1] * b[1] - a[2] * b[2]],
  turn: (q, v) => { const c = V.cross(q, v), d = V.cross(q, [c[0] + q[3] * v[0], c[1] + q[3] * v[1], c[2] + q[3] * v[2]]); return [v[0] + 2 * d[0], v[1] + 2 * d[1], v[2] + 2 * d[2]]; },
  /* from "straight up" to a direction */
  up: d => { const l = V.len(d) || 1, y = d[1] / l; if (y < -.9999) return [1, 0, 0, 0]; const q = [d[2] / l, 0, -d[0] / l, 1 + y], m = Math.hypot(...q); return q.map(x => x / m); },
};
const join = (...L) => { const v = [], t = []; for (const g of L) { const o = v.length / 6; for (const x of g.v) v.push(x); for (const i of g.t) t.push(i + o); } return { v, t }; };
const moved = (g, k, p) => ({ v: g.v.map((x, i) => { const c = i % 6; return c < 3 ? x * k[c] + p[c] : x; }), t: g.t });
/* the VYREX tower: a rounded square that turns while it rises */
function tower() { const n = 96, m = 72, v = [], t = [], P = (i, j) => { const h = j / m, a = i / n * Math.PI * 2, r = .5 * (1 - .34 * Math.pow(h, 1.35)), k = Math.pow(Math.pow(Math.abs(Math.cos(a)), 5) + Math.pow(Math.abs(Math.sin(a)), 5), -.2) * r, b = a + 1.15 * h; return [Math.cos(b) * k, h, Math.sin(b) * k]; };
  for (let j = 0; j <= m; j++) for (let i = 0; i <= n; i++) { const p = P(i, j), a = V.sub(P(i + .5, j), P(i - .5, j)), b = V.sub(P(i, Math.min(m, j + .5)), P(i, Math.max(0, j - .5))); v.push(...p, ...V.norm(V.cross(b, a))); if (i < n && j < m) { const o = j * (n + 1) + i; t.push(o, o + n + 1, o + 1, o + 1, o + n + 1, o + n + 2); } }
  { const o = v.length / 6; v.push(0, 1, 0, 0, 1, 0); for (let i = 0; i <= n; i++) v.push(...P(i, m), 0, 1, 0); for (let i = 0; i < n; i++) t.push(o, o + i + 2, o + i + 1); } return { v, t }; }
const SHAPE = {
  box: Shapes.box, pillar: () => Shapes.tube(16, 1), ball: () => Shapes.ball(14, 9), tower,
  /* a tree: a trunk, some branches and many small pieces of leaves around them */
  tree: (few = 0) => { const r = VC.rng(4), v = [], t = [], lobes = [[0, .74, 0, .27], [.20, .60, .07, .20], [-.19, .62, .10, .20], [.05, .57, -.21, .19], [-.10, .84, -.06, .16], [.12, .82, .05, .16]];
    const tube = (a, b, r0, r1) => { const o = v.length / 6, d = V.norm(V.sub(b, a)), x = V.norm(V.cross(d, [.3, .1, .9])), y = V.cross(d, x); for (const [p, w] of [[a, r0], [b, r1]]) for (let i = 0; i < 6; i++) { const c = Math.cos(i * 1.0472), s = Math.sin(i * 1.0472), n = V.add(V.mul(x, c), V.mul(y, s)); v.push(...V.add(p, V.mul(n, w)), ...V.mul(n, 2)); } for (let i = 0; i < 6; i++) { const k = (i + 1) % 6; t.push(o + i, o + k, o + 6 + k, o + i, o + 6 + k, o + 6 + i); } };
    tube([0, 0, 0], [.004, .36, .004], .024, .017); if (!few) for (const [x, y, z] of lobes) tube([.004, .33, .004], [x * .75, y, z * .75], .014, .004);
    for (let k = 0; k < 170; k++) { if (few && k % few) { for (let i = 0; i < 8; i++) r(); continue; } const [lx, ly, lz, s] = lobes[k < 50 ? 0 : 1 + k % 5], d = V.norm([r() - .5, r() - .42, r() - .5]), q = .55 + .45 * Math.sqrt(r()), p = [lx + d[0] * s * q, ly + d[1] * s * q * .86, lz + d[2] * s * q], n = V.norm(V.add(d, V.mul([r() - .5, r() - .5, r() - .5], 1.5))), x = V.norm(V.cross(n, [.2, .9, .4])), y = V.cross(n, x), w = (.062 + r() * .040) * (few ? Math.sqrt(few) * .94 : 1), sh = V.norm(V.add(V.mul(V.norm(V.sub(p, [0, .58, 0])), 1.1), V.mul(n, .45))), o = v.length / 6; v.push(...p, ...sh); for (const [a, b] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) v.push(...V.add(p, V.add(V.mul(x, a * w), V.mul(y, b * w))), ...V.mul(sh, .30)); for (let i = 0; i < 4; i++) t.push(o, o + 1 + i, o + 1 + (i + 1) % 4); } return { v, t }; },
  /* the same tree with fewer and larger leaves, for trees that are far away */
  trim: () => SHAPE.tree(4),
  bush: () => moved(Shapes.ball(6, 4), [.5, .32, .5], [0, .66, 0]),
  /* a sedan: cross-sections from the back to the front, with soft normals: [z, top, half width, half width of the roof, bottom] */
  car: () => { const S = [[-2.24, .60, .66, .60, .40], [-2.18, .80, .78, .68, .30], [-2.0, .93, .85, .72, .25], [-1.7, .97, .88, .72, .22], [-1.35, 1.17, .895, .64, .21], [-.95, 1.37, .90, .60, .20], [-.55, 1.45, .90, .60, .20], [-.1, 1.465, .90, .60, .20], [.35, 1.42, .90, .59, .20], [.75, 1.22, .90, .63, .20], [1.12, 1.0, .895, .71, .21], [1.55, .92, .88, .72, .22], [1.92, .82, .84, .69, .25], [2.14, .70, .77, .62, .30], [2.23, .56, .66, .52, .38]], v = [], t = [], m = 18;
    for (const [z, top, w, rw, b] of S) { const y1 = Math.min(.96, top - .03), H = [[0, b], [w * .74, b], [w * .97, b + .10], [w, Math.min(.56, top - .10)], [w * .985, Math.min(.80, top - .06)], [w * .93, y1], [(w * .93 + rw) / 2, (y1 + top) / 2], [rw, top - .045], [rw * .72, top], [0, top + .012]]; for (const [x, y] of H) v.push(x, y, z, 0, 0, 0); for (let k = 8; k > 0; k--) v.push(-H[k][0], H[k][1], z, 0, 0, 0); }
    const at = i => [v[i * 6], v[i * 6 + 1], v[i * 6 + 2]], face = (a, b, c) => { const n = V.cross(V.sub(at(b), at(a)), V.sub(at(c), at(a))); for (const i of [a, b, c]) for (let k = 0; k < 3; k++) v[i * 6 + 3 + k] += n[k]; t.push(a, b, c); };
    for (let i = 0; i + 1 < S.length; i++) for (let k = 0; k < m; k++) { const a = i * m + k, b = i * m + (k + 1) % m; face(a, b, b + m); face(a, b + m, a + m); } for (const [o, f] of [[0, 1], [(S.length - 1) * m, 0]]) for (let k = 1; k + 1 < m; k++) f ? face(o, o + k + 1, o + k) : face(o, o + k, o + k + 1);
    for (let i = 0; i < v.length; i += 6) { const n = V.norm([v[i + 3], v[i + 4], v[i + 5]]); v[i + 3] = n[0]; v[i + 4] = n[1]; v[i + 5] = n[2]; }
    for (const x of [-.80, .80]) for (const z of [-1.38, 1.36]) { const o = v.length / 6; for (let k = 0; k <= 14; k++) { const c = Math.cos(k / 14 * 6.2832), q = Math.sin(k / 14 * 6.2832); for (const e of [-.115, .115]) v.push(x + e, .33 + c * .33, z + q * .33, 0, c, q); } for (let k = 0; k < 14; k++) { const a = o + k * 2; t.push(a, a + 1, a + 3, a, a + 3, a + 2); } for (const e of [-1, 1]) { const c0 = v.length / 6; v.push(x + e * .115, .33, z, e, 0, 0); for (let k = 0; k <= 14; k++) v.push(x + e * .115, .33 + Math.cos(k / 14 * 6.2832) * .33, z + Math.sin(k / 14 * 6.2832) * .33, e, 0, 0); for (let k = 0; k < 14; k++) e > 0 ? t.push(c0, c0 + 1 + k, c0 + 2 + k) : t.push(c0, c0 + 2 + k, c0 + 1 + k); } } return { v, t }; },
  /* somebody on the pavement; the legs and arms move in the shader */
  man: () => { const tube = (x, y0, y1, r0, r1, z = 1) => { const g = Shapes.tube(7, r1 / r0); return moved(g, [r0 * 2, y1 - y0, r0 * 2 * z], [x, y0, 0]); }; return join(tube(-.095, 0, .86, .055, .085), tube(.095, 0, .86, .055, .085), tube(0, .80, 1.42, .165, .20, .62), tube(-.245, .78, 1.40, .040, .055), tube(.245, .78, 1.40, .040, .055), tube(0, 1.36, 1.50, .055, .05), moved(Shapes.ball(8, 6), [.105, .135, .12], [0, 1.62, .01])); },
};
VC.bigShape = n => (SHAPE[n.replace(/\d$/, '')] || Shapes.box)();
const WORDS = ['VYREX', 'CITY GATE', 'HOSPITAL', 'UNIVERSITY', 'BANK', 'ARCHIVE', 'OFFICE', 'FREE PROGRAM', 'YOUR FILES ARE LOCKED', 'PAY, OR LOSE THEM', 'ALL CLEAR', 'WARNING', 'OPEN HOUSE', 'GIK INSTITUTE', 'HACKED', 'PROTECTED'];

VC.Big = class extends VC.Engine {
  /* scale, smoothing, mirror, shadows, contact shading */
  steps() { return [[1, 4, .5, 1, 1], [.88, 4, .4, 1, 1], [.78, 2, .33, 1, 0], [.64, 0, .33, 1, 0], [.5, 0, 0, 0, 0]]; }
  programs() { const P = (v, f) => this.program(v, f), p = { obj: P(VS_OBJ, FS_OBJ), shade: P(VS_SHADE, FS_NONE), lshade: P(VS_SHADE, FS_LSHADE), land: P(VS_LAND, FS_LAND), sea: P(VS_LAND, FS_SEA), sky: P(VS_FULL, FS_SKY8), car: P(VS_CAR8, FS_CAR8), man: P(VS_MAN, FS_MAN), pool: P(VS_POOL, FS_POOL), dot: P(VS_DOT8, FS_DOT8), beam: P(VS_BEAM8, FS_BEAM8), fence: P(VS_FENCE, FS_FENCE), rain: P(VS_RAIN, FS_RAIN), ao: P(VS_FULL, FS_AO), down: P(VS_FULL, FS_DOWN8), up: P(VS_FULL, FS_UP), final: P(VS_FULL, FS_FINAL8) };
    /* every picture a shader reads has a fixed place, so nothing has to be bound twice */
    const gl = this.gl, at = { u_refl: 0, u_t: 0, u_depth: 0, u_b: 1, u_ao: 2, u_shadow: 3, u_state: 4, u_map: 5, u_text: 6, u_shadow2: 7 }; for (const k in p) { gl.useProgram(p[k].p); for (const n in at) if (p[k].u[n]) gl.uniform1i(p[k].u[n], at[n]); } return p; }
  makeBridge() {} makeNet() {}
  /* Four cameras at the same time: with part set, every draw() fills one quarter (pane 0 to 3) that
     keeps its picture, so the quarters can take turns, and compose() puts them on the screen. */
  compose() { const gl = this.gl, W = this.canvas.width, H = this.canvas.height, a = W >> 1, b = H >> 1; gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, null); this.panes.forEach((p, i) => { const x = i % 2 ? a : 0, y = i < 2 ? H - b : 0; gl.bindFramebuffer(gl.READ_FRAMEBUFFER, p.f); gl.blitFramebuffer(0, 0, p.w, p.h, x, y, x + a, y + b, gl.COLOR_BUFFER_BIT, gl.NEAREST); }); gl.bindFramebuffer(gl.FRAMEBUFFER, null); }
  size() { const k = this.key; super.size(); if (this.key === k) return; const gl = this.gl, w = this.w, h = this.h; this.depth = null;
    this.panes = this.part ? [0, 1, 2, 3].map(() => { const t = gl.createTexture(), f = gl.createFramebuffer(); gl.bindTexture(gl.TEXTURE_2D, t); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA8, w, h); gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, t, 0); const o = { t, f, w, h }; this.junk.push(o); return o; }) : null; if (this.ms && this.levels[this.q][4]) { const t = gl.createTexture(), f = gl.createFramebuffer(); gl.bindTexture(gl.TEXTURE_2D, t); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.DEPTH_COMPONENT24, w, h); for (const [a, b] of [[gl.TEXTURE_MIN_FILTER, gl.NEAREST], [gl.TEXTURE_MAG_FILTER, gl.NEAREST], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, a, b); gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, t, 0); gl.drawBuffers([gl.NONE]); gl.readBuffer(gl.NONE); this.depth = { t, f, w, h }; this.junk.push(this.depth);
      const a = gl.createTexture(), g = gl.createFramebuffer(), aw = w >> 1, ah = h >> 1; gl.bindTexture(gl.TEXTURE_2D, a); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA8, aw, ah); for (const [x, y] of [[gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, x, y); gl.bindFramebuffer(gl.FRAMEBUFFER, g); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, a, 0); this.ao = { t: a, f: g, w: aw, h: ah }; this.junk.push(this.ao); } gl.bindFramebuffer(gl.FRAMEBUFFER, null); }

  /* Trees are most of the triangles in the town. Every picture sorts them: the close ones are drawn in
     full, the others with a quarter of the leaves. The far shadows need all of them, in one list. */
  grow(d, attrs) {
    const gl = this.gl, n = d.length / FIX, list = shape => { const g = this.mesh(VC.bigShape(shape)), buf = gl.createBuffer(), data = new Float32Array(d.length); gl.bindVertexArray(g.vao); gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.bufferData(gl.ARRAY_BUFFER, data.byteLength, gl.DYNAMIC_DRAW); attrs(4, FIX * 4); return { mesh: g, n: 0, far: false, leaf: true, sorted: true, buf, data }; };
    const all = this.mesh(VC.bigShape('trim')); gl.bindVertexArray(all.vao); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, d, gl.STATIC_DRAW); attrs(4, FIX * 4); this.still.tree = { mesh: all, n, far: false, leaf: true, all: true }; this.trees = { d, n, at: null, close: this.still.close = list('tree'), away: this.still.away = list('trim') };
  }
  grove() {
    const T = this.trees, gl = this.gl, e = this.eye, R = 110 / this.tan[1]; if (!T || (T.at && Math.hypot(T.at[0] - e[0], T.at[1] - e[1], T.at[2] - e[2]) < 3 && Math.abs(T.R / R - 1) < .03)) return; T.at = [...e]; T.R = R; const { d, close: a, away: b } = T; a.n = b.n = 0;
    for (let i = 0; i < T.n; i++) { const o = i * FIX, x = d[o] - e[0], y = 5 - e[1], z = d[o + 2] - e[2], g = x * x + y * y + z * z < R * R ? a : b, w = g.n++ * FIX; for (let k = 0; k < FIX; k++) g.data[w + k] = d[o + k]; }
    for (const g of [a, b]) if (g.n) { gl.bindBuffer(gl.ARRAY_BUFFER, g.buf); gl.bufferSubData(gl.ARRAY_BUFFER, 0, g.data, 0, g.n * FIX); }
  }
  /* the town once: lists of still objects, the land, the water and the painted map.
     A list whose name ends in 2 is far away: it only throws the far shadows. */
  loadTown(w) {
    const gl = this.gl; this.still = {}; this.move = {}; const attrs = (n, stride) => { for (let i = 0; i < n; i++) { gl.enableVertexAttribArray(2 + i); gl.vertexAttribPointer(2 + i, 4, gl.FLOAT, false, stride, i * 16); gl.vertexAttribDivisor(2 + i, 1); } };
    for (const k in w.L) { const g = this.mesh(VC.bigShape(k)), d = new Float32Array(w.L[k].length * FIX); w.L[k].forEach((o, i) => d.set(VC.bigPack(o), i * FIX)); gl.bindVertexArray(g.vao); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, d, gl.STATIC_DRAW); attrs(4, FIX * 4); this.still[k] = { mesh: g, n: w.L[k].length, far: k.endsWith('2'), leaf: /tree|bush/.test(k) }; if (k === 'tree') this.grow(d, attrs); }
    for (const k in ROOM) { const g = this.mesh(VC.bigShape(k)), buf = gl.createBuffer(), data = new Float32Array(ROOM[k] * MOVE); gl.bindVertexArray(g.vao); gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.bufferData(gl.ARRAY_BUFFER, data.byteLength, gl.DYNAMIC_DRAW); attrs(5, MOVE * 4); this.move[k] = { mesh: g, buf, data, n: 0, max: ROOM[k] }; }
    const flat = (x0, x1, z0, z1, y) => { const v = [], t = []; const xs = [x0, -700, 0, 700, x1].filter((x, i, a) => !i || x > a[i - 1]); for (let i = 0; i + 1 < xs.length; i++) { const o = v.length / 6; for (const [x, z] of [[xs[i], z0], [xs[i], z1], [xs[i + 1], z1], [xs[i + 1], z0]]) v.push(x, y, z, 0, 1, 0); t.push(o, o + 1, o + 2, o, o + 2, o + 3); } return { v, t }; };
    this.land = this.mesh(join(flat(-7000, 7000, -7000, SHORE, 0), flat(-7000, 7000, FAR, 7000, 0))); this.sea = this.mesh(flat(-7000, 7000, SHORE - 2, FAR + 2, RIVER)); this.fenceMesh = this.mesh(Shapes.box());
    { const r = VC.rng(77), v = []; for (let i = 0; i < 5200; i++) { const p = [r(), r(), r()]; v.push(...p, 0, ...p, 1); } this.drops = this.plain(v, 4); }
    const pic = (unit, w0, h0, data, filter) => { const t = gl.createTexture(); gl.activeTexture(gl.TEXTURE0 + unit); gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, w0, h0, 0, gl.RGBA, gl.UNSIGNED_BYTE, data); for (const [a, b] of [[gl.TEXTURE_MIN_FILTER, filter], [gl.TEXTURE_MAG_FILTER, filter], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, a, b); return t; };
    this.state = new Uint8Array(128 * 128 * 4); this.stateTex = pic(4, 128, 128, this.state, gl.LINEAR); this.mapTex = pic(5, 64, 64, w.map, gl.NEAREST); this.textTex = this.letters();
    { const m = this.mesh(VC.bigShape('car')), b = this.carBuf = gl.createBuffer(); this.carData = new Float32Array(8 * 2400); this.carN = 0; gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, this.carData.byteLength, gl.DYNAMIC_DRAW); const hook = vao => { gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER, b); for (const i of [0, 1]) { gl.enableVertexAttribArray(2 + i); gl.vertexAttribPointer(2 + i, 4, gl.FLOAT, false, 32, i * 16); gl.vertexAttribDivisor(2 + i, 1); } }; hook(m.vao); this.carMesh = m; this.poolMesh = this.plain([-1, -1, 1, -1, 1, 1, -1, -1, 1, 1, -1, 1], 2); hook(this.poolMesh.vao); gl.bindVertexArray(null); }
    { const m = this.manMesh = this.mesh(VC.bigShape('man')), b = this.manBuf = gl.createBuffer(); this.manData = new Float32Array(8 * 600); this.manN = 0; gl.bindVertexArray(m.vao); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, this.manData.byteLength, gl.DYNAMIC_DRAW); for (const i of [0, 1]) { gl.enableVertexAttribArray(2 + i); gl.vertexAttribPointer(2 + i, 4, gl.FLOAT, false, 32, i * 16); gl.vertexAttribDivisor(2 + i, 1); } gl.bindVertexArray(null); }
    this.shadows = [3, 7].map(unit => { const t = gl.createTexture(), f = gl.createFramebuffer(); gl.activeTexture(gl.TEXTURE0 + unit); gl.bindTexture(gl.TEXTURE_2D, t); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.DEPTH_COMPONENT24, SHADOW, SHADOW); for (const [a, b] of [[gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE], [gl.TEXTURE_COMPARE_MODE, gl.COMPARE_REF_TO_TEXTURE], [gl.TEXTURE_COMPARE_FUNC, gl.LEQUAL]]) gl.texParameteri(gl.TEXTURE_2D, a, b); gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, t, 0); gl.drawBuffers([gl.NONE]); gl.readBuffer(gl.NONE); gl.bindFramebuffer(gl.FRAMEBUFFER, null); return f; }); gl.activeTexture(gl.TEXTURE0);
  }
  plain(v, size) { const gl = this.gl, vao = gl.createVertexArray(); gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(v), gl.STATIC_DRAW); gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, size, gl.FLOAT, false, 0, 0); gl.bindVertexArray(null); return { vao, n: v.length / size }; }
  /* the words on buildings and screens, one per row */
  letters() { this.wide = new Float32Array(16).fill(4); const gl = this.gl, c = document.createElement('canvas'), x = (c.width = 1024, c.height = 2048, c.getContext('2d')), t = gl.createTexture(); x.fillStyle = '#000'; x.fillRect(0, 0, 1024, 2048); x.fillStyle = '#fff'; x.textAlign = 'center'; x.textBaseline = 'middle'; WORDS.forEach((s, i) => { x.font = '600 104px "Avenir Next","Segoe UI",system-ui,sans-serif'; const w = x.measureText(s).width || 500; this.wide[i] = w / 104; x.save(); x.translate(512, i * 128 + 66); x.scale(980 / w, 1); x.fillText(s, 0, 0); x.restore(); });
    gl.activeTexture(gl.TEXTURE6); gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, c); for (const [a, b] of [[gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, a, b); return t; }

  begin() { for (const k in this.move) this.move[k].n = 0; this.dots.n = this.ribs.n = 0; this.carN = this.manN = 0; }
  /* one moving object: place, turn, size, colour, kind, how much it glows, extra */
  obj(shape, p, q, s, col, kind, al = 0, extra = 0, seed = .5) { const g = this.move[shape]; if (g.n >= g.max) return; const d = g.data, i = g.n++ * MOVE; d[i] = p[0]; d[i + 1] = p[1]; d[i + 2] = p[2]; d[i + 3] = seed; d[i + 4] = q[0]; d[i + 5] = q[1]; d[i + 6] = q[2]; d[i + 7] = q[3]; d[i + 8] = s[0]; d[i + 9] = s[1]; d[i + 10] = s[2]; d[i + 11] = kind; d[i + 12] = col[0]; d[i + 13] = col[1]; d[i + 14] = col[2]; d[i + 15] = extra; d[i + 16] = 0; d[i + 17] = 0; d[i + 18] = al; d[i + 19] = 0; }
  rod(shape, a, b, r, col, kind, al, extra) { const d = V.sub(b, a); this.obj(shape, a, Q.up(d), [r * 2, V.len(d), r * 2], col, kind, al, extra); }
  /* mark: 0 normal, 2 an attacker; brake 0 to .9 */
  car(x, y, z, yaw, col, brake = 0, mark = 0) { if (this.carN >= 2400) return; const d = this.carData, i = this.carN++ * 8; d[i] = x; d[i + 1] = y; d[i + 2] = z; d[i + 3] = yaw; d[i + 4] = col[0]; d[i + 5] = col[1]; d[i + 6] = col[2]; d[i + 7] = mark + brake; }

  /* somebody walking; way is how far they have come, which moves the legs */
  man(x, y, z, yaw, col, way) { if (this.manN >= 600) return; const d = this.manData, i = this.manN++ * 8; d[i] = x; d[i + 1] = y; d[i + 2] = z; d[i + 3] = yaw; d[i + 4] = col[0]; d[i + 5] = col[1]; d[i + 6] = col[2]; d[i + 7] = way; }

  camera(eye, target, fov, side = 0, up = 0, roll = 0) { super.camera(eye, target, fov, side, up); const f = this.f, asp = this.canvas.clientWidth / Math.max(1, this.canvas.clientHeight); if (roll) { const c = Math.cos(roll), s = Math.sin(roll), r = V.add(V.mul(this.r, c), V.mul(this.u, s)), u = V.sub(V.mul(this.u, c), V.mul(this.r, s)); this.r = r; this.u = u; } const P = perspective(fov, asp, NEAR, END); P[8] = -side; P[9] = -up; this.vp = mul4(P, lookAt(eye, this.r, this.u, f)); }
  sunView(at, S, dir) { const f = V.mul(dir, -1), r = V.norm(V.cross(f, [0, 1, 0])), u = V.cross(r, f), px = 2 * S / SHADOW, x = Math.round(V.dot(at, r) / px) * px, y = Math.round(V.dot(at, u) / px) * px, z = V.dot(at, f), B = S + 700, c = V.add(V.add(V.mul(r, x), V.mul(u, y)), V.mul(f, z - B)), n = 1, fa = 2 * B; const O = [1 / S, 0, 0, 0, 0, 1 / S, 0, 0, 0, 0, -2 / (fa - n), 0, 0, 0, -(fa + n) / (fa - n), 1]; return mul4(O, lookAt(c, r, u, f)); }

  use(p) { const gl = this.gl, u = p.u, s = this.f0, F = (n, v) => { if (u[n]) gl.uniform1f(u[n], v); }, T = (n, v) => { if (u[n]) gl.uniform3fv(u[n], v); }; gl.useProgram(p.p); if (u.u_vp) gl.uniformMatrix4fv(u.u_vp, false, this.vp); if (u.u_svp) gl.uniformMatrix4fv(u.u_svp, false, this.svp); if (u.u_svp2) gl.uniformMatrix4fv(u.u_svp2, false, this.svp2);
    const e = s.env; if (u.u_lens) gl.uniform3fv(u.u_lens, s.lens || NOLENS); F('u_lensn', s.lensn || 0); F('u_time', s.time); F('u_flip', this.flip); F('u_mir', s.mir); F('u_threat', s.threat); F('u_cut', s.cut); F('u_night', e.night); F('u_lit', e.lit); F('u_fogd', e.fog); F('u_fogh', e.mist); F('u_flash', s.flash); F('u_wet', e.wet); F('u_shon', this.shon); F('u_storm', e.storm); F('u_cloud', e.cloud); F('u_vk', s.vk); F('u_vr', s.vr); F('u_vs', s.vk * VC.ease((s.vr - 500) / 1500)); F('u_chg', s.charge); F('u_open', s.open); T('u_eye', this.eye); T('u_sun', e.sun); T('u_sunc', e.sunc); T('u_amb', e.amb); T('u_hz', e.hz); T('u_zn', e.zn); T('u_glow', e.glow);
    if (u.u_board) { gl.uniform4fv(u.u_board, this.boards); gl.uniform1fv(u.u_wide, this.wide); } if (u.u_lp) { gl.uniform4fv(u.u_lp, this.lp); gl.uniform4fv(u.u_lc, this.lc); } if (u.u_pp) { gl.uniform4fv(u.u_pp, this.pp); gl.uniform4fv(u.u_pc, this.pc); } return u; }
  things(p, pick = g => !g.all) { const gl = this.gl, u = this.use(p); for (const [set, dyn] of [[this.still, 0], [this.move, 1]]) { if (u.u_dyn) gl.uniform1f(u.u_dyn, dyn); for (const k in set) { const g = set[k]; if (!g.n || !pick(g)) continue; if (g.leaf) { gl.disable(gl.CULL_FACE); if (p === this.p.obj && this.flip > 0) gl.enable(gl.SAMPLE_ALPHA_TO_COVERAGE); } gl.bindVertexArray(g.mesh.vao); gl.drawElementsInstanced(gl.TRIANGLES, g.mesh.n, gl.UNSIGNED_SHORT, 0, g.n); if (g.leaf) { gl.enable(gl.CULL_FACE); gl.disable(gl.SAMPLE_ALPHA_TO_COVERAGE); } } } }
  drive() { const gl = this.gl; if (this.manN) { this.use(this.p.man); gl.bindVertexArray(this.manMesh.vao); gl.drawElementsInstanced(gl.TRIANGLES, this.manMesh.n, gl.UNSIGNED_SHORT, 0, this.manN); } if (!this.carN) return; this.use(this.p.car); gl.bindVertexArray(this.carMesh.vao); gl.drawElementsInstanced(gl.TRIANGLES, this.carMesh.n, gl.UNSIGNED_SHORT, 0, this.carN); }
  glow(h) { const gl = this.gl, f = this.f0; gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); gl.depthMask(false); gl.disable(gl.CULL_FACE); let u;
    if (this.flip > 0 && this.carN && f.env.night > .1) { this.use(this.p.pool); gl.bindVertexArray(this.poolMesh.vao); gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, this.carN); }
    if (this.flip > 0 && f.fences.length) { u = this.use(this.p.fence); gl.bindVertexArray(this.fenceMesh.vao); for (const d of f.fences) if (d.on > 0 && d.str > .002) { gl.uniform4f(u.u_d, d.x, d.z, d.w, d.d); gl.uniform4f(u.u_e, d.h, d.on, d.str, d.y || 0); gl.uniform3fv(u.u_col, d.col); gl.drawElements(gl.TRIANGLES, this.fenceMesh.n, gl.UNSIGNED_SHORT, 0); } }
    if (this.flip > 0 && this.ribs.n) { this.use(this.p.beam); gl.bindVertexArray(this.ribs.vao); gl.drawArrays(gl.TRIANGLES, 0, this.ribs.n); }
    if (this.dots.n) { u = this.use(this.p.dot); gl.uniform1f(u.u_px, h * .5 / this.tan[1]); gl.bindVertexArray(this.dots.vao); gl.drawArrays(gl.POINTS, 0, this.dots.n); }
    if (this.flip > 0 && f.env.rain > .02) { u = this.use(this.p.rain); const e = f.env, k = .20 + e.amb[2] * .5 + f.flash; gl.uniform4f(u.u_tint, .75 * k, .82 * k, .9 * k, e.rain * .30); gl.bindVertexArray(this.drops.vao); gl.drawArrays(gl.LINES, 0, this.drops.n); }
    gl.disable(gl.BLEND); gl.depthMask(true); }

  /* f: { time, threat, cut, fade, white, flash, sat, blur, env, at, reach, mir, vk, vr, charge, open, board, lights, rings, fences } */
  draw(f) { const gl = this.gl; this.size(); this.f0 = f; this.boards = f.board.length > 4 ? f.board : [...f.board, ...f.board, ...f.board]; for (const a of [this.lp, this.lc, this.pp, this.pc]) a.fill(0);
    f.lights.slice(0, 10).forEach((l, i) => { this.lp.set(l.slice(0, 4), i * 4); this.lc.set(l.slice(4, 7), i * 4); }); f.rings.slice(0, 4).forEach((l, i) => { this.pp.set(l.slice(0, 4), i * 4); this.pc.set(l.slice(4, 8), i * 4); });
    for (const k in this.move) { const g = this.move[k]; if (g.n) { gl.bindBuffer(gl.ARRAY_BUFFER, g.buf); gl.bufferSubData(gl.ARRAY_BUFFER, 0, g.data, 0, g.n * MOVE); } } if (this.manN) { gl.bindBuffer(gl.ARRAY_BUFFER, this.manBuf); gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.manData, 0, this.manN * 8); } if (this.carN) { gl.bindBuffer(gl.ARRAY_BUFFER, this.carBuf); gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.carData, 0, this.carN * 8); }
    for (const [s, w] of [[this.dots, 8], [this.ribs, 10]]) if (s.n) { gl.bindBuffer(gl.ARRAY_BUFFER, s.buf); gl.bufferSubData(gl.ARRAY_BUFFER, 0, s.data, 0, s.n * w); }
    if (this.stateNew) { gl.activeTexture(gl.TEXTURE4); gl.bindTexture(gl.TEXTURE_2D, this.stateTex); gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, 128, 128, gl.RGBA, gl.UNSIGNED_BYTE, this.state); this.stateNew = false; gl.activeTexture(gl.TEXTURE0); }
    gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.enable(gl.CULL_FACE); gl.depthMask(true); gl.frontFace(gl.CCW); let u; const lv = this.levels[this.q], sun = Math.max(...f.env.sunc); this.grove();
    this.shon = lv[3] && sun > .02 ? 1 : 0; const near = this.sunView(f.at, f.reach, f.env.sun); this.svp2 = this.sunView([0, 0, -60], 950, f.env.sun);
    if (this.shon) { this.flip = 1; gl.viewport(0, 0, SHADOW, SHADOW); gl.cullFace(gl.FRONT); gl.enable(gl.POLYGON_OFFSET_FILL); gl.polygonOffset(1.2, 2);
      /* the far shadows only change with the sun, so they are drawn again when it has moved */
      const key = f.env.sun.map(x => x.toFixed(3)).join(); if (key !== this.sunKey || (this.far0 = (this.far0 || 0) + 1) > 240) { this.sunKey = key; this.far0 = 0; this.svp = this.svp2; gl.bindFramebuffer(gl.FRAMEBUFFER, this.shadows[1]); gl.clear(gl.DEPTH_BUFFER_BIT); this.things(this.p.shade, g => !g.leaf); this.things(this.p.lshade, g => g.leaf && !g.sorted); }
      this.svp = near; gl.bindFramebuffer(gl.FRAMEBUFFER, this.shadows[0]); gl.clear(gl.DEPTH_BUFFER_BIT); this.things(this.p.shade, g => !g.far && !g.leaf); this.things(this.p.lshade, g => !g.far && g.leaf && !g.all); gl.disable(gl.POLYGON_OFFSET_FILL); gl.cullFace(gl.BACK); } this.svp = near;
    const ground = () => { for (const [p, m] of [['land', this.land], ['sea', this.sea]]) { if (p === 'sea' && this.flip < 0) continue; u = this.use(this.p[p]); gl.uniform2f(u.u_res, this.w, this.h); gl.uniform1f(u.u_mirror, this.refl && this.flip > 0 ? 1 : 0); gl.bindVertexArray(m.vao); gl.drawElements(gl.TRIANGLES, m.n, gl.UNSIGNED_SHORT, 0); } };
    if (this.refl) { gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, null); gl.bindFramebuffer(gl.FRAMEBUFFER, this.refl.f); gl.viewport(0, 0, this.refl.w, this.refl.h); gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); this.flip = -1; gl.frontFace(gl.CW); this.things(this.p.obj); this.drive(); this.glow(this.refl.h); gl.frontFace(gl.CCW); gl.enable(gl.CULL_FACE); }
    this.flip = 1; const t = this.ms || this.scene; gl.bindFramebuffer(gl.FRAMEBUFFER, t.f); gl.viewport(0, 0, this.w, this.h); gl.clear(gl.DEPTH_BUFFER_BIT); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, this.refl ? this.refl.t : null);
    this.things(this.p.obj); this.drive(); ground();
    u = this.use(this.p.sky); gl.uniform3fv(u.u_f, this.f); gl.uniform3fv(u.u_r, this.r); gl.uniform3fv(u.u_u, this.u); gl.uniform2fv(u.u_tan, this.tan); gl.uniform2fv(u.u_side, this.side); gl.bindVertexArray(this.empty); gl.drawArrays(gl.TRIANGLES, 0, 3); this.glow(this.h);
    if (this.ms) { gl.bindFramebuffer(gl.READ_FRAMEBUFFER, this.ms.f); gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, this.scene.f); gl.blitFramebuffer(0, 0, this.w, this.h, 0, 0, this.w, this.h, gl.COLOR_BUFFER_BIT, gl.NEAREST); if (this.depth) { gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, this.depth.f); gl.blitFramebuffer(0, 0, this.w, this.h, 0, 0, this.w, this.h, gl.DEPTH_BUFFER_BIT, gl.NEAREST); } }
    gl.disable(gl.DEPTH_TEST); gl.disable(gl.CULL_FACE); gl.bindVertexArray(this.empty); const pass = (dst, src) => { gl.bindFramebuffer(gl.FRAMEBUFFER, dst ? dst.f : null); gl.viewport(0, 0, dst ? dst.w : this.w, dst ? dst.h : this.h); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, src.t); }; for (const i of [1, 2]) { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, null); }
    if (this.depth) { pass(this.ao, this.depth); u = this.use(this.p.ao); gl.uniform2fv(u.u_tan, this.tan); gl.uniform2fv(u.u_side, this.side); gl.uniform2f(u.u_px, 1 / this.w, 1 / this.h); gl.drawArrays(gl.TRIANGLES, 0, 3); }
    let from = this.scene; u = this.use(this.p.down); this.blooms.forEach((b, i) => { pass(b, from); gl.uniform2f(u.u_px, 1 / from.w, 1 / from.h); gl.uniform3f(u.u_first, i ? 0 : 1, f.env.exp, 0); gl.drawArrays(gl.TRIANGLES, 0, 3); from = b; });
    u = this.use(this.p.up); gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); for (let i = this.blooms.length - 1; i > 0; i--) { pass(this.blooms[i - 1], this.blooms[i]); gl.uniform2f(u.u_px, 1 / this.blooms[i].w, 1 / this.blooms[i].h); gl.drawArrays(gl.TRIANGLES, 0, 3); } gl.disable(gl.BLEND);
    pass(this.part ? this.panes[this.pane] : null, this.scene); u = this.use(this.p.final); gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, this.blooms[0].t); gl.activeTexture(gl.TEXTURE2); gl.bindTexture(gl.TEXTURE_2D, this.depth ? this.ao.t : null); gl.uniform1f(u.u_aok, this.depth ? 1 : 0); if (this.depth) gl.uniform2f(u.u_px, 1 / this.ao.w, 1 / this.ao.h);
    const S = this.project(V.add(this.eye, V.mul(f.env.sun, 4000))), sx = S ? S.x / this.canvas.clientWidth : -9, sy = S ? 1 - S.y / this.canvas.clientHeight : -9, off = Math.max(Math.abs(sx - .5), Math.abs(sy - .5)); gl.uniform3f(u.u_sp, sx, sy, (1 - f.env.night) * (1 - f.env.cloud * .8) * (1 - f.vk) * VC.clamp((1.1 - off) / .5)); gl.uniform3fv(u.u_rayc, f.env.glow);
    gl.uniform1f(u.u_exp, f.env.exp); gl.uniform1f(u.u_blur, f.blur || 0); gl.uniform1f(u.u_fade, f.fade ?? 1); gl.uniform1f(u.u_white, f.white || 0); gl.uniform1f(u.u_sat, f.sat ?? 1); gl.drawArrays(gl.TRIANGLES, 0, 3); gl.activeTexture(gl.TEXTURE0); }
};
VC.Big.ROOM = ROOM;
VC.bigPack = o => { const q = o.q || [0, Math.sin((o.rot || 0) / 2), 0, Math.cos((o.rot || 0) / 2)]; return [o.x, o.y || 0, o.z, o.seed || 0, ...q, o.sx, o.sy, o.sz, o.kind || 0, ...(o.col || [1, 1, 1]), o.extra || 0]; };
})();
