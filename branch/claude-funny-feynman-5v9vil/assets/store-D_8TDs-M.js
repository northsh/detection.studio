var e=`
CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  time TEXT NOT NULL,
  source TEXT NOT NULL,
  app TEXT NOT NULL,
  raw TEXT NOT NULL,
  data TEXT NOT NULL,
  -- Set once a test has run: the test's id and the step (from 1) the event belongs to
  test TEXT,
  step INTEGER
);
CREATE INDEX events_source ON events (source);
CREATE VIEW syslog AS
  SELECT id, time, test, step, app AS program, data ->> 'facility' AS facility, data ->> 'severity' AS severity, data ->> 'message' AS message
  FROM events WHERE source = 'syslog';
CREATE VIEW auditd AS
  SELECT id, time, test, step, data ->> 'type' AS type, data ->> 'key' AS key, data ->> 'exe' AS exe, data ->> 'name' AS name, raw
  FROM events WHERE source = 'auditd';
CREATE VIEW process_creation AS
  SELECT id, time, test, step, data ->> 'User' AS User, data ->> 'Image' AS Image, data ->> 'CommandLine' AS CommandLine,
    data ->> 'ParentImage' AS ParentImage, data ->> 'ParentCommandLine' AS ParentCommandLine
  FROM events WHERE source = 'process_creation';
`,t=class t{sqlite3;db;constructor(e,t){this.sqlite3=e,this.db=t}static open(n){let r=new n.oo1.DB(`:memory:`);return r.exec(e),new t(n,r)}insert(e){if(!e.length)return;let t=this.db.prepare(`INSERT INTO events (id, time, source, app, raw, data) VALUES (?, ?, ?, ?, ?, ?)`);try{this.db.exec(`BEGIN`);for(let n of e)t.bind([n.id,n.time,n.source,n.app,n.raw,JSON.stringify(n.data)]).stepReset();this.db.exec(`COMMIT`)}finally{t.finalize()}}query(e,t=200){let n=[],r=[],i=this.db.prepare(e);try{if(!this.sqlite3.capi.sqlite3_stmt_readonly(i))throw Error(`The log store takes SELECT statements`);for(n.push(...i.getColumnNames());r.length<t&&i.step();)r.push(i.get([]))}finally{i.finalize()}return{columns:n,rows:r}}tag(e,t,n,r){this.db.exec({sql:`UPDATE events SET test = ?, step = ? WHERE id BETWEEN ? AND ?`,bind:[e,t,n,r]})}count(){return Number(this.db.selectValue(`SELECT count(*) FROM events`))}clear(){this.db.exec(`DELETE FROM events`)}close(){this.db.close()}};export{t as LogStore,e as SCHEMA};
//# sourceMappingURL=store-D_8TDs-M.js.map