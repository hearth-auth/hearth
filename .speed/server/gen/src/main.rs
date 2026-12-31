// open-loop generator, k6 constant-arrival style: N keep-alive connections, one request each at a time;
// an arrival with no idle connection is dropped.
use std::sync::atomic::{AtomicU64,Ordering::Relaxed};
use std::sync::{Arc,Mutex};
use std::time::{Duration,Instant};
use tokio::io::{AsyncReadExt,AsyncWriteExt};
use tokio::net::TcpStream;
struct S{lat:Vec<(u32,u32)>}
fn pct(v:&[u32],p:f64)->f64{ if v.is_empty(){return 0.0} v[((v.len()-1) as f64*p) as usize] as f64/1000.0 }
#[tokio::main(flavor="multi_thread",worker_threads=2)]
async fn main(){
  let a:Vec<String>=std::env::args().collect();
  let addr=a[1].clone(); let reqs:Vec<Vec<u8>>={let t=std::fs::read_to_string(&a[2]).unwrap(); serde_json::from_str::<Vec<String>>(&t).unwrap().into_iter().map(|s|s.into_bytes()).collect()};
  let rate:f64=a[3].parse().unwrap(); let secs:f64=a[4].parse().unwrap(); let conns:usize=a[5].parse().unwrap();
  let verbose=a.get(6).is_some();
  let reqs=Arc::new(reqs); let stats=Arc::new(Mutex::new(S{lat:Vec::new()})); let bad=Arc::new(AtomicU64::new(0));
  let (idle_tx,mut idle_rx)=tokio::sync::mpsc::unbounded_channel::<tokio::sync::mpsc::UnboundedSender<(usize,Instant)>>();
  let start=Instant::now()+Duration::from_secs(3);
  for _ in 0..conns{ let mut s=TcpStream::connect(&addr).await.expect("connect"); s.set_nodelay(true).unwrap();
    let (tx,mut rx)=tokio::sync::mpsc::unbounded_channel::<(usize,Instant)>(); let idle=idle_tx.clone(); let reqs=reqs.clone(); let stats=stats.clone(); let bad=bad.clone();
    idle.send(tx.clone()).unwrap();
    tokio::spawn(async move{ let mut buf=vec![0u8;8192]; let mut mine=Vec::new();
      while let Some((i,t))=rx.recv().await{
        if s.write_all(&reqs[i%reqs.len()]).await.is_err(){bad.fetch_add(1,Relaxed);break}
        let mut n=0; let ok; loop{ let k=match s.read(&mut buf[n..]).await{Ok(k)if k>0=>k,_=>{ok=None;break}}; n+=k;
          if let Some(h)=buf[..n].windows(4).position(|w|w==b"\r\n\r\n"){ let head=std::str::from_utf8(&buf[..h]).unwrap().to_ascii_lowercase();
            let cl:usize=head.split("content-length: ").nth(1).and_then(|x|x.split("\r\n").next()).and_then(|x|x.parse().ok()).unwrap_or(0);
            if n>=h+4+cl{ok=Some(head.starts_with("http/1.1 20")&& !buf[h..n].windows(14).any(|w|w==b"\"active\":false"));break}}}
        if ok!=Some(true){ if bad.fetch_add(1,Relaxed)<2{eprintln!("bad: {}",String::from_utf8_lossy(&buf[..n.min(300)]))} }
        if ok.is_none(){break}
        mine.push(((t-start).as_millis() as u32,t.elapsed().as_micros() as u32));
        {stats.lock().unwrap().lat.append(&mut mine)}
        let _=idle.send(tx.clone()); }
      }); }
  drop(idle_tx);
  tokio::time::sleep_until(start.into()).await;
  let total=(rate*secs) as usize; let mut dropped=vec![0u32;secs as usize+2]; let mut i=0;
  while i<total{ let due=((start.elapsed().as_secs_f64()*rate) as usize).min(total);
    while i<due{ match idle_rx.try_recv(){Ok(tx)=>{let _=tx.send((i,Instant::now()));}, Err(_)=>dropped[(start.elapsed().as_secs_f64()) as usize]+=1}; i+=1 }
    tokio::time::sleep(Duration::from_millis(1)).await }
  tokio::time::sleep(Duration::from_secs(2)).await;
  while let Ok(tx)=idle_rx.try_recv(){drop(tx)}
  drop(idle_rx); tokio::time::sleep(Duration::from_millis(300)).await;
  let st=stats.lock().unwrap(); let mut all:Vec<u32>=st.lat.iter().map(|x|x.1).collect(); all.sort();
  println!("rate {rate} ok/s {:.0} dropped {} bad {} p50 {:.2} p95 {:.2} p99 {:.2} p99.9 {:.2} max {:.2} ms",all.len() as f64/secs,dropped.iter().sum::<u32>(),bad.load(Relaxed),pct(&all,0.5),pct(&all,0.95),pct(&all,0.99),pct(&all,0.999),pct(&all,1.0));
  if verbose{ for s in 0..secs as u32{ let mut v:Vec<u32>=st.lat.iter().filter(|x|x.0/1000==s).map(|x|x.1).collect(); v.sort(); if pct(&v,0.99)>20.0{println!("  t={s}s n={} dropped {} p50 {:.1} p99 {:.1} max {:.1}",v.len(),dropped[s as usize],pct(&v,0.5),pct(&v,0.99),pct(&v,1.0))} } }
}
