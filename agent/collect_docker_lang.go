package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	dockerLanguageTimeout          = 10 * time.Second
	dockerMaxLanguageOutput        = 8 << 20
	dockerMaxLanguagePackages      = 4000
	dockerMaxTotalLanguagePackages = 12000
)

type dockerLanguagePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

const dockerPythonListScript = `import glob, importlib.metadata as m, json, os
out = []
seen = set()
def add(name, version):
    name = str(name or "")
    version = str(version or "")
    if not name or not version:
        return
    key = name.lower() + "@" + version
    if key in seen:
        return
    seen.add(key)
    out.append({"name": name, "version": version})
def collect(paths=None):
    try:
        dists = m.distributions(path=paths) if paths else m.distributions()
        for d in dists:
            md = d.metadata
            add(md.get("Name", "") if md is not None else "", d.version or "")
    except Exception:
        pass
collect(None)
roots = [os.getcwd(), '/opt/venv', '/venv', '/app', '/opt/app', '/usr/src/app', '/var/www', '/var/www/html']
seen_dirs = set()
for root in roots:
    for rel in ('', '.venv', 'venv'):
        base = os.path.join(root, rel) if rel else root
        for pattern in ('lib/python*/site-packages', 'lib64/python*/site-packages', 'Lib/site-packages', 'site-packages'):
            try:
                matches = glob.glob(os.path.join(base, pattern))
            except Exception:
                continue
            for p in matches[:4]:
                if p in seen_dirs or not os.path.isdir(p):
                    continue
                seen_dirs.add(p)
                collect([p])
print(json.dumps(out))
`

const dockerNodeListScript = `const fs=require('fs'),path=require('path');
const out=new Map();
function addFile(p){try{const j=JSON.parse(fs.readFileSync(p,'utf8'));if(j&&j.name&&j.version){const k=String(j.name)+'@'+String(j.version);if(!out.has(k))out.set(k,{name:String(j.name),version:String(j.version)});}}catch(e){}}
function scanNM(dir,depth){if(depth>2||out.size>=4000)return;let ents;try{ents=fs.readdirSync(dir,{withFileTypes:true});}catch(e){return;}
for(const e of ents){if(!e.isDirectory()||e.name.startsWith('.'))continue;const p=path.join(dir,e.name);if(e.name.startsWith('@')){let sub;try{sub=fs.readdirSync(p,{withFileTypes:true});}catch(x){continue;}for(const s of sub){if(!s.isDirectory())continue;const d=path.join(p,s.name);addFile(path.join(d,'package.json'));const n=path.join(d,'node_modules');if(fs.existsSync(n))scanNM(n,depth+1);if(out.size>=4000)return;}continue;}addFile(path.join(p,'package.json'));const n=path.join(p,'node_modules');if(fs.existsSync(n))scanNM(n,depth+1);if(out.size>=4000)return;}}
const roots=[process.cwd(),'/app','/usr/src/app','/opt/app','/var/www/html'];const seen=new Set();
for(const r of roots){if(!r)continue;let real;try{real=fs.realpathSync(r);}catch(e){continue;}if(seen.has(real))continue;seen.add(real);try{if(!fs.statSync(real).isDirectory())continue;}catch(e){continue;}addFile(path.join(real,'package.json'));const nm=path.join(real,'node_modules');if(fs.existsSync(nm))scanNM(nm,0);for(const sub of ['packages','apps','services']){const d=path.join(real,sub);if(fs.existsSync(d)){let ents;try{ents=fs.readdirSync(d,{withFileTypes:true});}catch(e){continue;}for(const e of ents){if(!e.isDirectory())continue;const q=path.join(d,e.name);addFile(path.join(q,'package.json'));const n=path.join(q,'node_modules');if(fs.existsSync(n))scanNM(n,0);}}}}
const gp=path.resolve(path.dirname(process.execPath),'..','lib','node_modules');if(fs.existsSync(gp))scanNM(gp,0);
console.log(JSON.stringify([...out.values()]));
`

const dockerRubyListScript = `require 'json'
require 'rubygems'
out = []
seen = {}
Gem::Specification.each do |s|
  name = s.name.to_s
  version = s.version.to_s
  next if name.empty? || version.empty?
  key = name.downcase + '@' + version
  next if seen[key]
  seen[key] = true
  out << { 'name' => name, 'version' => version }
end
puts JSON.generate(out)
`

const dockerPHPPackageListScript = `$roots=[getcwd(),'/app','/usr/src/app','/opt/app','/var/www/html','/var/www'];$seen=[];$out=[];$files=[];
foreach($roots as $r){if(!is_string($r)||$r===''||!is_dir($r))continue;$f=$r.'/vendor/composer/installed.json';if(is_file($f))$files[]=$f;}
foreach(array_unique($files) as $f){$j=json_decode(@file_get_contents($f),true);if(!is_array($j))continue;$pkgs=isset($j['packages'])&&is_array($j['packages'])?$j['packages']:$j;foreach($pkgs as $p){if(!is_array($p)||empty($p['name'])||empty($p['version']))continue;$k=$p['name'].'@'.$p['version'];if(isset($seen[$k]))continue;$seen[$k]=1;$out[]=['name'=>(string)$p['name'],'version'=>(string)$p['version']];}}
echo json_encode($out);`

func dockerExecCapture(ctx context.Context, binary, containerID string,
	timeout time.Duration, args ...string) ([]byte, error) {
	subctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := append([]string{"exec", "-e", "LC_ALL=C", containerID}, args...)
	command := exec.CommandContext(subctx, binary, argv...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, dockerMaxLanguageOutput+1))
	if len(data) > dockerMaxLanguageOutput {
		_ = command.Process.Kill()
		_ = command.Wait()
		return nil, fmt.Errorf("Docker language query output exceeded %d bytes", dockerMaxLanguageOutput)
	}
	waitErr := command.Wait()
	if subctx.Err() != nil {
		_ = command.Process.Kill()
		return nil, subctx.Err()
	}
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil {
		return nil, waitErr
	}
	return data, nil
}

func parseDockerLanguageJSON(data []byte) []dockerLanguagePackage {
	start := bytes.IndexByte(data, '[')
	end := bytes.LastIndexByte(data, ']')
	if start < 0 || end <= start {
		return nil
	}
	var parsed []dockerLanguagePackage
	if err := json.Unmarshal(data[start:end+1], &parsed); err != nil {
		return nil
	}
	out := make([]dockerLanguagePackage, 0, len(parsed))
	seen := make(map[string]bool)
	for _, item := range parsed {
		name := cleanText(item.Name, 511)
		version := cleanText(item.Version, 255)
		if name == "" || version == "" {
			continue
		}
		key := strings.ToLower(name) + "\x00" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, dockerLanguagePackage{Name: name, Version: version})
		if len(out) >= dockerMaxLanguagePackages {
			break
		}
	}
	return out
}

func dockerLanguageApps(source string, packages []dockerLanguagePackage) []Application {
	apps := make([]Application, 0, len(packages))
	arch := normalizedArchitecture(runtime.GOARCH)
	for _, item := range packages {
		apps = append(apps, Application{
			Key:           source + ":" + item.Name + ":" + item.Version,
			Name:          item.Name,
			Version:       item.Version,
			Source:        source,
			SourcePackage: cleanText(item.Name, 255),
			SourceVersion: cleanText(item.Version, 255),
			Architecture:  arch,
		})
	}
	return apps
}

func appendDockerLanguageApps(apps []Application, seen map[string]bool,
	source string, packages []dockerLanguagePackage) []Application {
	for _, app := range dockerLanguageApps(source, packages) {
		if len(apps) >= dockerMaxTotalLanguagePackages {
			break
		}
		key := strings.ToLower(app.Source) + "\x00" +
			strings.ToLower(app.Name) + "\x00" + app.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		apps = append(apps, app)
	}
	return apps
}

func dockerExecCaptureTolerant(ctx context.Context, binary, containerID string,
	timeout time.Duration, args ...string) ([]byte, error) {
	subctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := append([]string{"exec", "-e", "LC_ALL=C", containerID}, args...)
	command := exec.CommandContext(subctx, binary, argv...)
	command.Env = append(os.Environ(), "LC_ALL=C")
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, dockerMaxLanguageOutput+1))
	if len(data) > dockerMaxLanguageOutput {
		_ = command.Process.Kill()
		_ = command.Wait()
		return nil, fmt.Errorf("Docker probe output exceeded %d bytes", dockerMaxLanguageOutput)
	}
	waitErr := command.Wait()
	if subctx.Err() != nil {
		_ = command.Process.Kill()
		return nil, subctx.Err()
	}
	if readErr != nil {
		return nil, readErr
	}
	if len(data) == 0 && waitErr != nil {
		return nil, waitErr
	}
	return data, nil
}

func readDockerLanguagePackages(ctx context.Context, binary, containerID string) ([]Application, []string) {
	type probe struct {
		source  string
		paths   [][]string
		timeout time.Duration
	}
	probes := []probe{
		{source: "pypi", timeout: dockerLanguageTimeout, paths: [][]string{
			{"python3", "-c", dockerPythonListScript},
			{"python", "-c", dockerPythonListScript},
			{"/opt/venv/bin/python", "-c", dockerPythonListScript},
			{"/venv/bin/python", "-c", dockerPythonListScript},
		}},
		{source: "npm", timeout: dockerLanguageTimeout, paths: [][]string{
			{"node", "-e", dockerNodeListScript},
		}},
		{source: "rubygems", timeout: dockerLanguageTimeout, paths: [][]string{
			{"ruby", "-e", dockerRubyListScript},
		}},
		{source: "packagist", timeout: dockerLanguageTimeout, paths: [][]string{
			{"php", "-r", dockerPHPPackageListScript},
		}},
	}
	var apps []Application
	seen := make(map[string]bool)
	for _, probe := range probes {
		if ctx.Err() != nil {
			break
		}
		for _, args := range probe.paths {
			if ctx.Err() != nil {
				break
			}
			output, err := dockerExecCapture(ctx, binary, containerID, probe.timeout, args...)
			if err != nil {
				continue
			}
			packages := parseDockerLanguageJSON(output)
			if len(packages) > 0 {
				apps = appendDockerLanguageApps(apps, seen, probe.source, packages)
				break
			}
		}
	}
	apps = readDockerExtraLanguagePackages(ctx, binary, containerID, apps, seen)
	return apps, nil
}
