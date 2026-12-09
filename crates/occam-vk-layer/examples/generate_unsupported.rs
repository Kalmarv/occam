//! Generate against ash 0.38.0+1.3.281 sources and Vulkan-Headers v1.4.369/registry/vk.xml.
//! Committed output needs neither an SDK nor this generator at runtime.
use quote::{format_ident, quote};
use roxmltree::Node;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
fn child_text<'a>(n: Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    n.children()
        .find(|c| c.has_tag_name(tag))
        .and_then(|c| c.text())
}
fn scalar(name: &str, types: &BTreeMap<String, Node<'_, '_>>) -> Option<String> {
    Some(match name {
        "void" => "()".into(),
        "uint8_t" => "u8".into(),
        "int8_t" => "i8".into(),
        "uint16_t" => "u16".into(),
        "int16_t" => "i16".into(),
        "uint32_t" | "VkBool32" | "VkFlags" => "u32".into(),
        "int32_t" => "i32".into(),
        "uint64_t" | "VkDeviceSize" | "VkDeviceAddress" | "VkFlags64" => "u64".into(),
        "int64_t" => "i64".into(),
        "size_t" => "usize".into(),
        "float" => "f32".into(),
        "double" => "f64".into(),
        "VkResult" => "Result".into(),
        "VkDevice" => "Device".into(),
        "VkInstance" => "Instance".into(),
        "VkPhysicalDevice" => "PhysicalDevice".into(),
        "VkCommandBuffer" => "CommandBuffer".into(),
        "VkQueue" => "Queue".into(),
        _ => {
            let n = *types.get(name)?;
            if let Some(alias) = n.attribute("alias") {
                return scalar(alias, types);
            }
            match n.attribute("category")? {
                "enum" => "i32".into(),
                "handle" => {
                    if child_text(n, "type") == Some("VK_DEFINE_NON_DISPATCHABLE_HANDLE") {
                        "u64".into()
                    } else {
                        "*mut c_void".into()
                    }
                }
                "basetype" | "bitmask" => {
                    let text = n.children().filter_map(|c| c.text()).collect::<String>();
                    if text.contains('*') {
                        "*mut c_void".into()
                    } else {
                        return scalar(child_text(n, "type")?, types);
                    }
                }
                _ => return None,
            }
        }
    })
}
fn raw_signature(
    node: Node<'_, '_>,
    types: &BTreeMap<String, Node<'_, '_>>,
) -> Option<syn::TypeBareFn> {
    let mut params = Vec::new();
    for (i, p) in node
        .children()
        .filter(|p| p.has_tag_name("param"))
        .enumerate()
    {
        let text = p.children().filter_map(|c| c.text()).collect::<String>();
        // Pointees are never inspected. All C data pointers have the same ABI;
        // even pointers-to-pointers can be forwarded as opaque pointer values.
        let ty = if text.contains('*') || text.contains('[') {
            "*const c_void".into()
        } else {
            scalar(child_text(p, "type")?, types)?
        };
        params.push(format!("arg{i}: {ty}"));
    }
    let proto = node.children().find(|p| p.has_tag_name("proto"))?;
    let ret = scalar(child_text(proto, "type")?, types)?;
    let output = if ret == "()" {
        String::new()
    } else {
        format!(" -> {ret}")
    };
    syn::parse_str(&format!(
        "unsafe extern \"system\" fn({}){output}",
        params.join(",")
    ))
    .ok()
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        4,
        "generate_unsupported ASH_SRC VK_XML OUTPUT_RS"
    );
    let xml = std::fs::read_to_string(&args[2]).unwrap();
    let doc = roxmltree::Document::parse(&xml).unwrap();
    assert!(
        xml.contains("<name>VK_HEADER_VERSION</name> 369</type>"),
        "expected Vulkan header 369"
    );
    let manifest = std::fs::read_to_string(Path::new(&args[1]).join("../Cargo.toml")).unwrap();
    assert!(manifest.contains("version = \"0.38.0+1.3.281\""));
    let mut signatures = BTreeMap::new();
    for file in ["features.rs", "extensions.rs"] {
        let src = std::fs::read_to_string(Path::new(&args[1]).join("vk").join(file)).unwrap();
        for item in syn::parse_file(&src).unwrap().items {
            if let syn::Item::Type(t) = item {
                if let syn::Type::BareFn(f) = *t.ty {
                    signatures.insert(t.ident.to_string(), f);
                }
            }
        }
    }
    let mut types = BTreeMap::new();
    for n in doc
        .descendants()
        .filter(|n| n.has_tag_name("type") && n.parent().is_some_and(|p| p.has_tag_name("types")))
    {
        if let Some(name) = n.attribute("name").or_else(|| child_text(n, "name")) {
            types.insert(name.to_owned(), n);
        }
    }
    let mut commands = BTreeMap::new();
    let mut definitions = BTreeMap::new();
    for n in doc.descendants().filter(|n| {
        n.has_tag_name("command") && n.parent().is_some_and(|p| p.has_tag_name("commands"))
    }) {
        let name = n
            .attribute("name")
            .or_else(|| {
                n.children()
                    .find(|n| n.has_tag_name("proto"))
                    .and_then(|p| child_text(p, "name"))
            })
            .unwrap()
            .to_owned();
        commands.insert(
            name.clone(),
            n.attribute("alias").unwrap_or(&name).to_owned(),
        );
        if n.attribute("alias").is_none() {
            definitions.insert(name, n);
        }
    }
    let known: Vec<_> = commands.keys().cloned().collect();
    let mut wrappers = Vec::new();
    let mut arms = Vec::new();
    let mut generated = BTreeSet::new();
    let mut uncovered = Vec::new();
    let mut raw_count = 0;
    for (name, alias) in &commands {
        let node = definitions[alias];
        let first_type = node
            .children()
            .find(|n| n.has_tag_name("param"))
            .and_then(|p| child_text(p, "type"));
        let host = first_type == Some("VkDevice")
            && !name.starts_with("vkGet")
            && !name.starts_with("vkEnumerate");
        if !name.starts_with("vkCmd") && !name.starts_with("vkQueue") && !host {
            continue;
        }
        let typed = signatures
            .get(&format!("PFN_{alias}"))
            .or_else(|| signatures.get(&format!("PFN_{name}")));
        let raw = if typed.is_none() {
            raw_signature(node, &types)
        } else {
            None
        };
        let Some(sig) = typed.or(raw.as_ref()) else {
            eprintln!("UNCOVERED ABI {name}");
            uncovered.push(name.clone());
            continue;
        };
        if typed.is_none() {
            raw_count += 1;
        }
        let wrapper = format_ident!("forward_{}", name);
        let pfn = format_ident!(
            "PFN_{}",
            if signatures.contains_key(&format!("PFN_{alias}")) {
                alias
            } else {
                name
            }
        );
        let fn_type = if typed.is_some() {
            quote!(vk::#pfn)
        } else {
            quote!(#sig)
        };
        let inputs = &sig.inputs;
        let output = &sig.output;
        let arg_names: Vec<_> = inputs.iter().map(|i| &i.name.as_ref().unwrap().0).collect();
        let first = arg_names[0];
        let (lookup, gap) = if name.starts_with("vkCmd") {
            (format_ident!("command_dispatch"), format_ident!("command"))
        } else if name.starts_with("vkQueue") {
            (format_ident!("queue_dispatch"), format_ident!("queue"))
        } else {
            (format_ident!("device_dispatch"), format_ident!("host"))
        };
        let fail = match output {
            syn::ReturnType::Default => quote!(return),
            syn::ReturnType::Type(_, t) if quote!(#t).to_string() == "Result" => {
                quote!(return vk::Result::ERROR_INITIALIZATION_FAILED)
            }
            _ => {
                eprintln!("UNCOVERED return {name}");
                uncovered.push(name.clone());
                continue;
            }
        };
        let c_name = syn::LitByteStr::new(
            format!("{name}\0").as_bytes(),
            proc_macro2::Span::call_site(),
        );
        wrappers.push(
            quote! {unsafe extern "system" fn #wrapper(#inputs) #output {
                let Some(dispatch)=crate::#lookup(#first)else{#fail;};
                let name=CStr::from_bytes_with_nul_unchecked(#c_name);
                let Some(next)=crate::next_device_proc(dispatch.table.handle(),name)else{#fail;};
                crate::unsupported_events::#gap(#first,#name);
                let next:#fn_type=std::mem::transmute(next);next(#(#arg_names),*)
            }},
        );
        let bytes = syn::LitByteStr::new(name.as_bytes(), proc_macro2::Span::call_site());
        arms.push(quote!(#bytes=>Some(std::mem::transmute::<#fn_type,unsafe extern "system" fn()>(#wrapper)),));
        generated.insert(name.clone());
    }
    let bytes = |names: &Vec<String>| {
        names
            .iter()
            .map(|n| syn::LitByteStr::new(n.as_bytes(), proc_macro2::Span::call_site()))
            .collect::<Vec<_>>()
    };
    let known_bytes = bytes(&known);
    let uncovered_bytes = bytes(&uncovered);
    let wrapper_count = generated.len();
    let uncovered_match = if uncovered_bytes.is_empty() {
        quote!(false)
    } else {
        quote!(matches!(name.to_bytes(),#(#uncovered_bytes)|*))
    };
    let code = quote! {
        #![allow(non_snake_case,unused_imports)]
        use ash::vk::{self,*};use std::ffi::{CStr,c_char,c_void,c_int};
        const _:()=assert!(vk::HEADER_VERSION==281,"regenerate when changing ash header");
        #[cfg(all(test,not(feature="journal")))]pub const WRAPPER_COUNT:usize=#wrapper_count;
        pub fn registry_known(name:&CStr)->bool{matches!(name.to_bytes(),#(#known_bytes)|*)}
        pub fn uncovered_mutator(name:&CStr)->bool{let _=name;#uncovered_match}
        pub unsafe fn resolve(name:&CStr)->vk::PFN_vkVoidFunction{match name.to_bytes(){#(#arms)* _=>None}}
        #(#wrappers)*
    };
    let code = code.to_string().replace("crate :: vk ::", "vk ::");
    let header="// @generated by examples/generate_unsupported.rs; do not edit.\n// Registry: Vulkan-Headers v1.4.369/registry/vk.xml (matches local header 369).\n// ash 0.38.0+1.3.281 typed PFNs where available; newer ABI uses registry scalar\n// widths and opaque data pointers (no pointer dereferencing or driver guesses).\n";
    std::fs::write(&args[3], format!("{header}{code}\n")).unwrap();
    assert!(std::process::Command::new("rustfmt")
        .args(["--edition", "2021", &args[3]])
        .status()
        .unwrap()
        .success());
    eprintln!(
        "Generated {} wrappers ({} raw ABI); {} known commands; {} uncovered",
        generated.len(),
        raw_count,
        known.len(),
        uncovered.len()
    );
}
