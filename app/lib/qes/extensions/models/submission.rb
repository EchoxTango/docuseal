# frozen_string_literal: true

module Qes
  module Extensions
    module Models
      module Submission
        extend ActiveSupport::Concern

        prepended do
          before_validation :maybe_preserve_qes_order, on: :create
          validate :qes_signing_order, on: :create
        end

        private

        # Snapshot obálky má přednost před živou šablonou: API může role sloučit,
        # pořadí změnit nebo šablonu odpojit (`with_template: false`). Stejná
        # pravidla výběru jako za běhu: pole `Qes.template_fields`, podepisující
        # `template_submitters || template.submitters` (`Submitters.current_submitter_order?`).
        def qes_snapshot_fields
          Qes.template_fields(self)
        end

        def qes_snapshot_submitters
          template_submitters || template&.submitters || []
        end

        # QES řetězení podpisů vyžaduje striktní pořadí (SPEC § 4.6).
        # `QES_ENABLED=false` je feature gate (nález #10): s vypnutým QES
        # zůstává upstream pořadí, ne naše vynucené `preserved`.
        def maybe_preserve_qes_order
          return unless Qes.enabled?

          fields = qes_snapshot_fields
          return if fields.none? { |field| field['type'] == 'qes' }

          self.submitters_order = :preserved
          # Požadavky QES polí (level, required) se zmrazí při vzniku
          # submissionu (#16); dál se čtou ze snapshotu, ne z šablony.
          # Snapshot musí být úplný jako po `Submissions.update_template_fields!`:
          # upstream ho doplňuje až při prvním odeslání formuláře a jen když
          # `template_fields` chybí; s naším předvyplněním by `template_schema`
          # zůstalo prázdné a upstream generátor PDF obyčejného podepisujícího
          # by spadl (`template_schema.filter_map`).
          self.template_fields ||= fields.deep_dup
          return if template.blank?

          self.template_schema = template.schema.deep_dup if template_schema.blank?
          self.variables_schema = template.variables_schema.deep_dup if variables_schema.blank?
          self.template_submitters = template.submitters.deep_dup if template_submitters.blank?
        end

        # Stejná pravidla jako u šablony, ale nad výsledným snapshotem obálky:
        # šablona mohla být uložená s vypnutým QES. Obyčejný podpis po
        # certifikátovém by zahodil kryptografický podpis.
        def qes_signing_order
          return unless Qes.enabled?

          Qes::SigningOrder.violations(qes_snapshot_submitters, qes_snapshot_fields,
                                       order_mode: submitters_order).each do |key|
            errors.add(:base, key)
          end
        end
      end
    end
  end
end
