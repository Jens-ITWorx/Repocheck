'use client';
import {useEffect,useState} from 'react';

export function useViewPreferences() {
  const [reducedMotion,setReducedMotion]=useState(true),[hidden,setHidden]=useState(false);
  useEffect(()=>{
    const media=window.matchMedia('(prefers-reduced-motion: reduce)');
    const motion=()=>setReducedMotion(media.matches),visibility=()=>setHidden(document.hidden);
    motion();visibility();media.addEventListener('change',motion);document.addEventListener('visibilitychange',visibility);
    return ()=>{media.removeEventListener('change',motion);document.removeEventListener('visibilitychange',visibility);};
  },[]);
  return {reducedMotion,hidden};
}
