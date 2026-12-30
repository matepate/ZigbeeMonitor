export const SESSION_RANGES=[
  [60,"Last 60 seconds"],[300,"Last 5 minutes"],[900,"Last 15 minutes"],
  [3600,"Last hour"],[21600,"Last 6 hours"],[86400,"Last 24 hours"],
  [172800,"Last 2 days"],[604800,"Last 7 days"],[1209600,"Last 14 days"],
  [2592000,"Last 30 days"],[0,"Entire retained session"],
] as const;
export const refreshInterval=(seconds:number,shortMs:number)=>seconds===0||seconds>86400?null:seconds>3600?60000:shortMs;
