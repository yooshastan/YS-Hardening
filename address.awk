# Canonicalize a single local IP address. No external commands or DNS lookups.
function bad(){exit 1}
function hex(s,    i,n,c){n=0; for(i=1;i<=length(s);i++){c=index("0123456789abcdef",substr(s,i,1))-1;if(c<0)bad();n=n*16+c}return n}
function part(s, a,    i,n){if(s=="")return 0;n=split(s,a,":");for(i=1;i<=n;i++)if(a[i]!~/^[0-9a-f]+$/||length(a[i])>4)bad();return n}
NR!=1{bad()}
{
 s=tolower($0)
 if(s~/^[0-9.]+$/){n=split(s,a,".");if(n!=4)bad();for(i=1;i<=4;i++){if(a[i]!~/^[0-9]+$/||length(a[i])>3||(length(a[i])>1&&substr(a[i],1,1)=="0")||a[i]+0>255)bad();v[i]=a[i]+0}if(!(v[1]==10||(v[1]==172&&v[2]>=16&&v[2]<=31)||(v[1]==192&&v[2]==168)||(v[1]==169&&v[2]==254)))bad();if(v[4]==0||v[4]==255)bad();print "4 " v[1] "." v[2] "." v[3] "." v[4];next}
 if(s!~/^[0-9a-f:]+$/||index(s,":::"))bad();pos=index(s,"::");if(pos){left=substr(s,1,pos-1);right=substr(s,pos+2);if(index(right,"::"))bad();nl=part(left,l);nr=part(right,r);if(nl+nr>=8)bad();for(i=1;i<=nl;i++)v[i]=hex(l[i]);for(i=nl+1;i<=8-nr;i++)v[i]=0;for(i=1;i<=nr;i++)v[8-nr+i]=hex(r[i])}else{n=part(s,a);if(n!=8)bad();for(i=1;i<=8;i++)v[i]=hex(a[i])}
 # Link-local and unique-local unicast only.
 if(!((v[1]>=65152&&v[1]<=65215)||(v[1]>=64512&&v[1]<=65023)))bad()
 best=0;start=0;for(i=1;i<=8;){if(v[i]!=0){i++;continue}j=i;while(j<=8&&v[j]==0)j++;if(j-i>best){best=j-i;start=i}i=j}
 out="";for(i=1;i<=8;i++){if(best>=2&&i==start){out=out "::";i+=best-1;continue}if(out!=""&&substr(out,length(out),1)!=":")out=out ":";out=out sprintf("%x",v[i])}print "6 " out
}
