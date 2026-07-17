#[macro_export]
macro_rules! impl_serialize_for_bitflags {
    ($flags: ident) => {
        impl serde::ser::Serialize for $flags {
            fn serialize<S>(&self, serializer: S) -> ::std::result::Result<S::Ok, S::Error>
            where
                S: serde::ser::Serializer,
            {
                let debug = format!("{:?}", &self);
                // bitflags Debug is typically `TypeName(FLAG_A | FLAG_B)`.
                // Serialize only the inner flag expression to keep output concise.
                if let Some(start) = debug.find('(')
                    && debug.ends_with(')')
                    && start + 1 < debug.len()
                {
                    serializer.serialize_str(&debug[start + 1..debug.len() - 1])
                } else {
                    serializer.serialize_str(&debug)
                }
            }
        }
    };
}
