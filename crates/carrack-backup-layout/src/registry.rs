use crate::evaluate::{canonical_digest, evaluate_layout, validate_layout_plan, validate_spec};
use crate::{LayoutError, LayoutPlan, LayoutSpec, MemberDescriptor};
use std::collections::BTreeMap;

/// Statically composed registry of exact provider dataset layouts.
#[derive(Clone, Debug)]
pub struct LayoutRegistry {
    specs: Vec<LayoutSpec>,
    root: String,
}

impl LayoutRegistry {
    /// Validates, sorts, and freezes a registry from compiled provider specs.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid specification, duplicate exact key, or
    /// canonical encoding failure.
    pub fn new(mut specs: Vec<LayoutSpec>) -> Result<Self, LayoutError> {
        if specs.is_empty() {
            return Err(LayoutError::InvalidSpec(
                "layout registry must not be empty".to_owned(),
            ));
        }
        for spec in &specs {
            validate_spec(spec)?;
        }
        specs.sort_by(|left, right| layout_key(left).cmp(&layout_key(right)));
        for pair in specs.windows(2) {
            if layout_key(&pair[0]) == layout_key(&pair[1]) {
                return Err(LayoutError::DuplicateRegistration(format!(
                    "{}/{}/{}",
                    pair[0].provider_id, pair[0].dataset_id, pair[0].source_schema_id
                )));
            }
        }
        let root = canonical_digest(b"carrack-backup-layout-registry/v1", &specs)?;
        Ok(Self { specs, root })
    }

    /// Resolves one exact provider, dataset, and source-schema key.
    ///
    /// # Errors
    ///
    /// Returns [`LayoutError::UnknownLayout`] when the exact key is absent.
    pub fn resolve(
        &self,
        provider_id: &str,
        dataset_id: &str,
        source_schema_id: &str,
    ) -> Result<&LayoutSpec, LayoutError> {
        self.specs
            .binary_search_by(|spec| {
                layout_key(spec).cmp(&(provider_id, dataset_id, source_schema_id))
            })
            .map(|index| &self.specs[index])
            .map_err(|_| LayoutError::UnknownLayout {
                provider_id: provider_id.to_owned(),
                dataset_id: dataset_id.to_owned(),
                source_schema_id: source_schema_id.to_owned(),
            })
    }

    /// Proves that a frozen plan is the exact evaluation of one registered
    /// provider extension over the supplied byte-pinned members.
    ///
    /// # Errors
    ///
    /// Returns an error when the plan is malformed, its exact provider scope
    /// is absent, or any layout output differs from the registered spec.
    pub fn validate_plan(
        &self,
        plan: &LayoutPlan,
        members: &[MemberDescriptor],
    ) -> Result<(), LayoutError> {
        validate_layout_plan(plan)?;
        let first = plan.records.first().ok_or_else(|| {
            LayoutError::InvalidMember("registered layout plan has no records".to_owned())
        })?;
        let spec = self.resolve(
            &first.provider_id,
            &first.source_dataset_id,
            &first.provider_schema_id,
        )?;
        let expected = evaluate_layout(spec, members)?;
        if expected != *plan {
            return Err(LayoutError::InvalidMember(
                "layout plan is not the exact output of its registered provider spec".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns the canonical root of the exact registered specifications used
    /// by a finite set of layout plans.
    ///
    /// The complete registry remains the authorization source, but unrelated
    /// compiled provider extensions do not perturb a backup set that does not
    /// use them.
    ///
    /// # Errors
    ///
    /// Returns an error when no plan is supplied or a plan has an invalid or
    /// unregistered exact provider scope.
    pub fn selected_root<'a>(
        &self,
        plans: impl IntoIterator<Item = &'a LayoutPlan>,
    ) -> Result<String, LayoutError> {
        let mut selected = BTreeMap::new();
        for plan in plans {
            validate_layout_plan(plan)?;
            let first = plan.records.first().ok_or_else(|| {
                LayoutError::InvalidMember("registered layout plan has no records".to_owned())
            })?;
            let spec = self.resolve(
                &first.provider_id,
                &first.source_dataset_id,
                &first.provider_schema_id,
            )?;
            selected.insert(layout_key(spec), spec.clone());
        }
        if selected.is_empty() {
            return Err(LayoutError::InvalidMember(
                "selected layout registry must not be empty".to_owned(),
            ));
        }
        LayoutRegistry::new(selected.into_values().collect()).map(|registry| registry.root)
    }

    /// Returns the domain-separated canonical root of every registered spec.
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Returns registered specifications in canonical exact-key order.
    #[must_use]
    pub fn specs(&self) -> &[LayoutSpec] {
        &self.specs
    }
}

fn layout_key(spec: &LayoutSpec) -> (&str, &str, &str) {
    (
        spec.provider_id.as_str(),
        spec.dataset_id.as_str(),
        spec.source_schema_id.as_str(),
    )
}
