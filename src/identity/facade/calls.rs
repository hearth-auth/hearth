macro_rules! identity_facade {
    (
        hot_path {
            $(
                $(#[$hot_meta:meta])*
                fn $hot:ident($($hot_arg:ident: $hot_ty:ty),* $(,)?) -> $hot_ret:ty;
            )*
        }
        blocking {
            $(
                $(#[$meta:meta])*
                fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> Result<$ok:ty, IdentityError>;
            )*
        }
        hashing {
            $(
                $(#[$hash_meta:meta])*
                fn $hash:ident(
                    $hash_realm:ident: &RealmId,
                    $($hash_arg:ident: $hash_ty:ty),* $(,)?
                ) -> Result<$hash_ok:ty, IdentityError>;
            )*
        }
        infallible {
            $(
                $(#[$plain_meta:meta])*
                fn $plain:ident($($plain_arg:ident: $plain_ty:ty),* $(,)?) -> $plain_ret:ty;
            )*
        }
        own_error {
            $(
                $(#[$own_meta:meta])*
                fn $own:ident($($own_arg:ident: $own_ty:ty),* $(,)?) -> Result<$own_ok:ty, $own_err:ty>;
            )*
        }
        effect_only {
            $(
                $(#[$effect_meta:meta])*
                fn $effect:ident($($effect_arg:ident: $effect_ty:ty),* $(,)?);
            )*
        }
    ) => {
        impl IdentityFacade {
            $(
                $(#[$hot_meta])*
                pub fn $hot(&self, $($hot_arg: $hot_ty),*) -> $hot_ret {
                    self.engine.$hot($($hot_arg),*)
                }
            )*

            $(
                $(#[$meta])*
                pub async fn $name(&self, $($arg: $ty),*) -> Result<$ok, IdentityError> {
                    let engine = Arc::clone(&self.engine);
                    $(let $arg = <$ty as Carried>::own($arg);)*
                    off_thread(stringify!($name), self.acting.clone(), move || {
                        engine.$name($(<$ty as Carried>::lend(&$arg)),*)
                    })
                    .await
                }
            )*

            $(
                $(#[$hash_meta])*
                pub async fn $hash(
                    &self,
                    $hash_realm: &RealmId,
                    $($hash_arg: $hash_ty),*
                ) -> Result<$hash_ok, IdentityError> {
                    let engine = Arc::clone(&self.engine);
                    let realm = $hash_realm.clone();
                    $(let $hash_arg = <$hash_ty as Carried>::own($hash_arg);)*
                    let acting = self.acting.clone();
                    let call = off_thread(stringify!($hash), acting, move || {
                        engine.$hash(&realm, $(<$hash_ty as Carried>::lend(&$hash_arg)),*)
                    });
                    admitted_for_hashing($hash_realm, call).await
                }
            )*

            $(
                $(#[$plain_meta])*
                pub async fn $plain(
                    &self,
                    $($plain_arg: $plain_ty),*
                ) -> Result<$plain_ret, IdentityError> {
                    let engine = Arc::clone(&self.engine);
                    $(let $plain_arg = <$plain_ty as Carried>::own($plain_arg);)*
                    off_thread(stringify!($plain), self.acting.clone(), move || {
                        Ok(engine.$plain($(<$plain_ty as Carried>::lend(&$plain_arg)),*))
                    })
                    .await
                }
            )*
        }

        impl IdentityFacade {
            $(
                $(#[$own_meta])*
                pub async fn $own(&self, $($own_arg: $own_ty),*) -> Result<$own_ok, $own_err> {
                    let engine = Arc::clone(&self.engine);
                    $(let $own_arg = <$own_ty as Carried>::own($own_arg);)*
                    off_thread(stringify!($own), self.acting.clone(), move || {
                        Ok(engine.$own($(<$own_ty as Carried>::lend(&$own_arg)),*))
                    })
                    .await
                    .unwrap_or_else(|unfinished| Err(<$own_err>::from(unfinished)))
                }
            )*

            $(
                $(#[$effect_meta])*
                pub async fn $effect(&self, $($effect_arg: $effect_ty),*) {
                    let engine = Arc::clone(&self.engine);
                    $(let $effect_arg = <$effect_ty as Carried>::own($effect_arg);)*
                    off_thread(stringify!($effect), self.acting.clone(), move || {
                        engine.$effect($(<$effect_ty as Carried>::lend(&$effect_arg)),*);
                        Ok(())
                    })
                    .await
                    .unwrap_or_default();
                }
            )*
        }

        #[cfg(test)]
        pub(super) const FACADE_METHODS: &[&str] = &[
            $(stringify!($hot),)*
            $(stringify!($name),)*
            $(stringify!($hash),)*
            $(stringify!($plain),)*
            $(stringify!($own),)*
            $(stringify!($effect),)*
        ];
    };
}
