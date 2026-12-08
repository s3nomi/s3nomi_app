//! Compatibility shim delegating `pin_utils::pin_mut!` to `core::pin::pin!`.

#![no_std]

#[doc(hidden)]
pub mod __private {
    pub use core::marker::Unpin;
    pub use core::pin::{Pin, pin};
}

/// Pins values on the stack using `core::pin::pin!`.
#[macro_export]
macro_rules! pin_mut {
    ($($x:ident),* $(,)?) => { $(
        #[allow(unused_mut)]
        let mut $x = $crate::__private::pin!($x);
    )* }
}

/// Pinned field projection macro using direct struct destructuring (`let Self { $f: field_ref, .. } = this;`)
/// so `!Unpin` wrapper types implementing `DerefMut` cannot invoke `DerefMut::deref_mut` or project fields
/// from `Self::Target` (`RUSTSEC-2026-0441` mitigation).
#[macro_export]
macro_rules! unsafe_pinned {
    ($v:vis $f:ident: $t:ty) => {
        $v fn $f<'__a>(
            self: $crate::__private::Pin<&'__a mut Self>,
        ) -> $crate::__private::Pin<&'__a mut $t> {
            #[allow(unsafe_code)]
            let this: &'__a mut Self =
                unsafe { $crate::__private::Pin::into_inner_unchecked(self) };
            let Self { $f: field_ref, .. } = this;
            let field_ref: &'__a mut $t = field_ref;
            #[allow(unsafe_code)]
            unsafe { $crate::__private::Pin::new_unchecked(field_ref) }
        }
    };
}

/// Unpinned field projection macro enforcing `$t: Unpin` and direct struct destructuring
/// (`let Self { $f: field_ref, .. } = this;`) so `DerefMut` coercion is rejected (`RUSTSEC-2026-0441` mitigation).
#[macro_export]
macro_rules! unsafe_unpinned {
    ($v:vis $f:ident: $t:ty) => {
        $v fn $f<'__a>(
            self: $crate::__private::Pin<&'__a mut Self>,
        ) -> &'__a mut $t
        where
            $t: $crate::__private::Unpin,
        {
            #[allow(unsafe_code)]
            let this: &'__a mut Self =
                unsafe { $crate::__private::Pin::into_inner_unchecked(self) };
            let Self { $f: field_ref, .. } = this;
            let field_ref: &'__a mut $t = field_ref;
            $crate::__private::Pin::into_inner($crate::__private::Pin::new(field_ref))
        }
    };
}
