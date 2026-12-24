//! `#[api_handler]`: collect the hooks of an API handler type.
//!
//! The attribute goes on an `impl` block. It reads the `#[apihook(...)]` and `#[impdata(...)]` attributes of the
//! functions in the block, and implements `ApiHandler` for the type with the tables of these functions:
//!
//! ```ignore
//! #[api_handler("kernel32")]
//! impl Kernel32 {
//!     #[apihook("GetTickCount", argc = 0)]
//!     fn GetTickCount(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> { … }
//!
//!     #[apihook("EnumFontsA", argc = 4)]
//!     async fn EnumFontsA(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u64> { … }
//!
//!     #[impdata("_acmdln")]
//!     fn _acmdln(emu: &mut WindowsEmulator, address: u64) -> Result<u64> { … }
//! }
//! ```
//!
//! `apihook` takes the export name (the name of the function if it is absent), `argc`, `conv` (a `CALL_CONV_*`
//! constant) and `ordinal`. A handler returns `Result<T>`, where `T` implements `IntoHandlerResult`.
use proc_macro::TokenStream;
use quote::quote;
use syn::{
    Expr, Ident, ImplItem, ItemImpl, LitStr, Token,
    parse::{Parse, ParseStream},
    parse_macro_input,
};

struct Hook {
    name: Option<LitStr>,
    argc: Option<Expr>,
    conv: Option<Expr>,
    ordinal: Option<Expr>,
}

impl Parse for Hook {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut hook = Hook { name: None, argc: None, conv: None, ordinal: None };
        while !input.is_empty() {
            if input.peek(LitStr) {
                hook.name = Some(input.parse()?);
            } else {
                let key: Ident = input.parse()?;
                input.parse::<Token![=]>()?;
                let value: Expr = input.parse()?;
                match key.to_string().as_str() {
                    "argc" => hook.argc = Some(value),
                    "conv" => hook.conv = Some(value),
                    "ordinal" => hook.ordinal = Some(value),
                    _ => return Err(syn::Error::new(key.span(), "expected argc, conv or ordinal")),
                }
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(hook)
    }
}

#[proc_macro_attribute]
pub fn api_handler(attribute: TokenStream, item: TokenStream) -> TokenStream {
    let module = parse_macro_input!(attribute as LitStr);
    let mut block = parse_macro_input!(item as ItemImpl);
    let handler = block.self_ty.clone();
    let mut functions = Vec::new();
    let mut data = Vec::new();
    for item in &mut block.items {
        let ImplItem::Fn(function) = item else { continue };
        let ident = function.sig.ident.clone();
        let is_coroutine = function.sig.asyncness.is_some();
        let mut kept = Vec::new();
        for attribute in std::mem::take(&mut function.attrs) {
            if attribute.path().is_ident("apihook") {
                let hook = match &attribute.meta {
                    syn::Meta::Path(_) => Hook { name: None, argc: None, conv: None, ordinal: None },
                    _ => match attribute.parse_args::<Hook>() {
                        Ok(hook) => hook,
                        Err(error) => return error.to_compile_error().into(),
                    },
                };
                let name = hook.name.unwrap_or_else(|| LitStr::new(&ident.to_string(), ident.span()));
                let argc = hook.argc.map_or(quote!(0), |e| quote!(#e));
                let conv = hook.conv.map_or(quote!(crate::winenv::arch::CALL_CONV_STDCALL), |e| quote!(#e));
                let ordinal = hook.ordinal.map_or(quote!(None), |e| quote!(Some(#e)));
                let call = if is_coroutine {
                    quote!(crate::winenv::api::api::HandlerFunction::Coroutine(|mut co, argv, ctx| {
                        Box::pin(async move {
                            let result = #handler::#ident(&mut co, argv, ctx).await?;
                            Ok(crate::winenv::api::api::IntoHandlerResult::into_handler_result(result))
                        })
                    }))
                } else {
                    quote!(crate::winenv::api::api::HandlerFunction::Direct(|emu, argv, ctx| {
                        let result = #handler::#ident(emu, argv, ctx)?;
                        Ok(crate::winenv::api::api::IntoHandlerResult::into_handler_result(result))
                    }))
                };
                functions.push(quote!(crate::winenv::api::api::FunctionHook {
                    name: #name,
                    function: #call,
                    argc: #argc,
                    conv: #conv,
                    ordinal: #ordinal,
                }));
            } else if attribute.path().is_ident("impdata") {
                let name = match attribute.parse_args::<LitStr>() {
                    Ok(name) => name,
                    Err(error) => return error.to_compile_error().into(),
                };
                data.push(
                    quote!(crate::winenv::api::api::DataHook { name: #name, function: #handler::#ident }),
                );
            } else {
                kept.push(attribute);
            }
        }
        function.attrs = kept;
    }
    quote! {
        #[allow(non_snake_case, clippy::unnecessary_wraps)]
        #block

        impl crate::winenv::api::api::ApiHandler for #handler {
            const NAME: &'static str = #module;

            fn functions() -> &'static [crate::winenv::api::api::FunctionHook] {
                const HOOKS: &[crate::winenv::api::api::FunctionHook] = &[#(#functions),*];
                HOOKS
            }

            fn data() -> &'static [crate::winenv::api::api::DataHook] {
                const HOOKS: &[crate::winenv::api::api::DataHook] = &[#(#data),*];
                HOOKS
            }
        }
    }
    .into()
}
