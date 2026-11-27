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
        # pořadí změnit nebo šablonu odpojit (`with_template: false`).
        def qes_snapshot_fields
          template_fields.presence || template&.fields || []
        end

        def qes_snapshot_submitters
          template_submitters.presence || template&.submitters || []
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
          self.template_fields ||= fields.deep_dup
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
