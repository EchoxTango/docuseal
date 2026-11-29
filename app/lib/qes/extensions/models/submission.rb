# frozen_string_literal: true

module Qes
  module Extensions
    module Models
      module Submission
        extend ActiveSupport::Concern

        prepended do
          before_validation :maybe_preserve_qes_order, on: :create
        end

        private

        # QES řetězení podpisů vyžaduje striktní pořadí (SPEC § 4.6).
        # `QES_ENABLED=false` je feature gate (nález #10): s vypnutým QES
        # zůstává upstream pořadí, ne naše vynucené `preserved`.
        def maybe_preserve_qes_order
          return unless Qes.enabled?
          return if template.blank? || template.fields.none? { |field| field['type'] == 'qes' }

          self.submitters_order = :preserved
          # Požadavky QES polí (level, required) se zmrazí při vzniku
          # submissionu (#16); dál se čtou ze snapshotu, ne z šablony.
          # Snapshot musí být úplný jako po `Submissions.update_template_fields!`:
          # upstream ho doplňuje až při prvním odeslání formuláře a jen když
          # `template_fields` chybí. S předvyplněnými poli by `template_schema`
          # zůstalo prázdné a upstream generátor PDF kresleného podepisujícího
          # (smíšená obálka) by spadl na `template_schema.filter_map`.
          self.template_fields ||= template.fields.deep_dup
          self.template_schema = template.schema.deep_dup if template_schema.blank?
          self.variables_schema = template.variables_schema.deep_dup if variables_schema.blank?
          self.template_submitters = template.submitters.deep_dup if template_submitters.blank?
        end
      end
    end
  end
end
