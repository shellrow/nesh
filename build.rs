// BSD kernel message and ioctl layouts depend on the target SDK (including its
// architecture). Extract integer constants from a target object, without running
// a target executable or linking any C code into nesh.
use object::{Object, ObjectSection, ObjectSymbol};
use std::{collections::BTreeSet, env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    if !matches!(os.as_str(), "macos" | "freebsd" | "netbsd" | "openbsd") {
        return;
    }
    let mut headers = String::from(
        r"#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/route.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet/icmp6.h>
#include <netinet6/nd6.h>
",
    );
    let mut structs = vec![
        (
            "ROUTE",
            "rt_msghdr",
            "rtm_msglen rtm_version rtm_type rtm_index rtm_seq rtm_pid rtm_errno rtm_flags rtm_addrs rtm_inits rtm_rmx.rmx_expire",
        ),
        ("LINK", "sockaddr_dl", "sdl_data"),
        ("IFREQ", "ifreq", "ifr_addr ifr_flags ifr_mtu"),
        ("ALIAS", "ifaliasreq", "ifra_addr ifra_mask ifra_broadaddr"),
        (
            "ALIAS6",
            "in6_aliasreq",
            "ifra_addr ifra_prefixmask ifra_dstaddr ifra_lifetime.ia6t_vltime ifra_lifetime.ia6t_pltime",
        ),
        (
            "IFREQ6",
            "in6_ifreq",
            "ifr_addr ifr_ifru.ifru_flags6 ifr_ifru.ifru_lifetime.ia6t_pltime ifr_ifru.ifru_lifetime.ia6t_vltime",
        ),
        ("NEIGH", "in6_nbrinfo", "addr expire isrouter state"),
    ];
    let mut constants = String::from(
        "RTM_VERSION RTM_GET RTM_ADD RTM_DELETE RTM_CHANGE RTM_NEWADDR RTM_DELADDR RTM_IFINFO
         RTAX_MAX RTAX_DST RTAX_GATEWAY RTAX_NETMASK RTA_DST RTA_GATEWAY RTA_NETMASK RTA_IFP
         RTF_UP RTF_STATIC RTF_HOST RTF_GATEWAY RTF_LLDATA RTV_EXPIRE IFT_ETHER NET_RT_FLAGS NET_RT_DUMP
         SIOCGNBRINFO_IN6 ND6_LLINFO_INCOMPLETE ND6_LLINFO_REACHABLE ND6_LLINFO_STALE ND6_LLINFO_DELAY
         ND6_LLINFO_PROBE SIOCGIFFLAGS SIOCSIFFLAGS SIOCSIFMTU SIOCAIFADDR SIOCDIFADDR
         SIOCAIFADDR_IN6 SIOCDIFADDR_IN6 SIOCGIFAFLAG_IN6 SIOCGIFALIFETIME_IN6
         IN6_IFF_DUPLICATED IN6_IFF_TENTATIVE IN6_IFF_DEPRECATED IN6_IFF_TEMPORARY IN6_IFF_AUTOCONF",
    );
    headers += "#ifndef RTF_LLDATA\n#define RTF_LLDATA RTF_LLINFO\n#endif\n";
    for flag in [
        "RTF_PERMANENT_ARP",
        "RTF_LOCAL",
        "RTF_BROADCAST",
        "RTF_MULTICAST",
        "RTF_PINNED",
        "RTF_ANNOUNCE",
        "RTF_WASCLONED",
    ] {
        headers += &format!("#ifndef {flag}\n#define {flag} 0\n#endif\n");
        constants.push(' ');
        constants.push_str(flag);
    }
    for (i, kind) in [
        "RTM_DESYNC",
        "RTM_PROPOSAL",
        "RTM_CHGADDR",
        "RTM_IFINFO2",
        "RTM_IFANNOUNCE",
        "RTM_REDIRECT",
    ]
    .into_iter()
    .enumerate()
    {
        headers += &format!("#ifndef {kind}\n#define {kind} {}\n#endif\n", 256 + i);
        constants.push(' ');
        constants.push_str(kind);
    }
    if os == "macos" {
        headers += "#include <sys/socketvar.h>\n#include <netinet/in_pcb.h>\n";
        structs.extend([
            ("GEN", "xinpgen", "xig_len xig_gen"),
            ("PCB", "xinpcb64", "xi_len inp_gencnt inp_vflag inp_lport inp_fport inp_laddr inp_faddr in6p_laddr in6p_faddr"),
        ]);
        constants += " INP_IPV6";
    } else {
        structs.push((
            "DATA",
            "if_data",
            "ifi_ibytes ifi_obytes ifi_ipackets ifi_opackets ifi_ierrors ifi_oerrors ifi_iqdrops",
        ));
        if os != "netbsd" {
            structs.push(("DATA", "if_data", "ifi_oqdrops"));
        }
        if os == "freebsd" {
            headers += "#include <sys/user.h>\n";
            structs.push((
                "PROC",
                "kinfo_proc",
                "ki_pid ki_start.tv_sec ki_start.tv_usec",
            ));
        } else {
            structs.push((
                "PROC",
                if os == "netbsd" {
                    "kinfo_proc2"
                } else {
                    "kinfo_proc"
                },
                "p_pid p_ustart_sec p_ustart_usec",
            ));
        }
    }
    if os == "openbsd" {
        structs.push(("ROUTE", "rt_msghdr", "rtm_hdrlen rtm_tableid rtm_priority"));
        constants += " RT_TABLEID_MAX RTP_PROPOSAL_STATIC RTA_DNS";
    }
    if matches!(os.as_str(), "netbsd" | "freebsd") {
        headers += "#include <unistd.h>\n#include <sys/acl.h>\n#include <sys/extattr.h>\n";
        constants += " ACL_TYPE_ACCESS ACL_TYPE_NFS4 _PC_ACL_EXTENDED _PC_ACL_NFS4 EXTATTR_NAMESPACE_USER EXTATTR_NAMESPACE_SYSTEM";
    }
    let mut values = Vec::new();
    let mut defs = String::new();
    for c in constants.split_whitespace() {
        defs += &format!("pub const {c}: u32 = V[{}];\n", values.len());
        values.push(c.to_string());
    }
    let mut sizes = BTreeSet::new();
    for (prefix, ty, fields) in structs {
        let name = format!("{prefix}_SIZE");
        if sizes.insert(prefix) {
            defs += &format!("pub const {name}: usize = V[{}] as usize;\n", values.len());
            values.push(format!("sizeof(struct {ty})"));
        }
        for field in fields.split_whitespace() {
            let name = field.rsplit('.').next().unwrap().to_ascii_uppercase();
            let i = values.len();
            defs += &format!(
                "pub const {prefix}_{name}: Field = Field(V[{i}] as usize, V[{}] as usize);\n",
                i + 1
            );
            values.push(format!("offsetof(struct {ty},{field})"));
            values.push(format!("sizeof(((struct {ty}*)0)->{field})"));
        }
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let source = out.join("layout.c");
    fs::write(
        &source,
        format!(
            "{headers}\nconst uint32_t nesh_layout[] = {{ {} }};\n",
            values.join(",\n")
        ),
    )
    .unwrap();
    let obj = out.join("layout.o");
    let cc = cc::Build::new().get_compiler();
    assert!(
        cc.to_command()
            .arg("-fno-lto")
            .arg("-c")
            .arg(&source)
            .arg("-o")
            .arg(&obj)
            .status()
            .unwrap()
            .success(),
        "cannot read target SDK layouts"
    );
    let bytes = fs::read(obj).unwrap();
    let file = object::File::parse(&bytes[..]).unwrap();
    let sym = file
        .symbols()
        .find(|s| {
            s.name()
                .is_ok_and(|n| n.trim_start_matches('_') == "nesh_layout")
        })
        .unwrap();
    let section = file.section_by_index(sym.section_index().unwrap()).unwrap();
    let data = section
        .data_range(sym.address(), (values.len() * 4) as u64)
        .unwrap()
        .unwrap();
    let numbers = data
        .as_chunks::<4>()
        .0
        .iter()
        .map(|v| {
            if file.is_little_endian() {
                u32::from_le_bytes(*v)
            } else {
                u32::from_be_bytes(*v)
            }
        })
        .collect::<Vec<_>>();
    fs::write(
        out.join("bsd_layout.rs"),
        format!("const V: &[u32] = &{numbers:?};\n{defs}"),
    )
    .unwrap();
}
