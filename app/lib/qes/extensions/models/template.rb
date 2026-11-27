# frozen_string_literal: true

module Qes
  module Extensions
    module Models
      module Template
        extend ActiveSupport::Concern

        prepended do
          validate :qes_signing_order
        end

        private

        # `QES_ENABLED=false` je feature gate (nález #10): s vypnutým QES se naše
        # validace nespouští, takže operátor může QES šablonu i od-QESovat.
        # Pravidla pořadí (obyčejní podepisující před certifikátovými, striktní
        # pořadí) jsou v `Qes::SigningOrder`, společné s obálkou.
        def qes_signing_order
          return unless Qes.enabled?

          Qes::SigningOrder.violations(submitters, fields, order_mode: preferences['submitters_order']).each do |key|
            errors.add(:fields, key)
          end
        end
      end
    end
  end
end
