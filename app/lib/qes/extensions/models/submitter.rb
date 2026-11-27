# frozen_string_literal: true

module Qes
  module Extensions
    module Models
      module Submitter
        extend ActiveSupport::Concern

        prepended do
          has_many :qes_sessions, dependent: :destroy

          before_validation :ensure_qes_completion,
                            if: -> { Qes.enabled? && completed_at_changed? && completed_at.present? }
          before_validation :ensure_qes_values, if: -> { Qes.enabled? && values_changed? }
        end

        def with_signature_fields?
          super || qes_signature_field?
        end

        private

        def qes_signature_field?
          Qes.active_for?(submission) &&
            Qes.template_fields(submission).any? do |field|
              field['submitter_uuid'] == uuid && field['type'] == 'qes'
            end
        end

        def ensure_qes_completion
          if Qes.missing_required_sessions(self).present?
            raise Submitters::SubmitValues::ValidationError, 'Required QES signatures are missing'
          end

          # Běhová pojistka pořadí (SPEC § 4.6): jakmile někdo podepsal
          # certifikátem nebo právě podepisuje (živá session), každé další
          # dokončení musí nést vlastní certifikátový podpis (i podepisující,
          # který by volitelné pole `qes` přeskočil, nebo dokončení přes API
          # mimo pořadí). Upstream generátor by jinak PDF přestavěl a podpis
          # zahodil, případně by do připraveného TBS nepřibyly hodnoty. Šablona
          # i obálka to hlídají už při uložení; tady se chrání samotné dokončení.
          if completing_without_certificate_after_certificate?
            raise Submitters::SubmitValues::ValidationError,
                  'Certificate signature is required after a previous certificate signature'
          end

          Qes::ValueValidator.call(values, self)
        end

        def completing_without_certificate_after_certificate?
          return false unless Qes.active_for?(submission)
          return false if qes_sessions.completed.exists?

          Qes.certificate_phase_started?(submission, except: self, include_live: true)
        end

        def ensure_qes_values
          Qes::ValueValidator.call(values, self)
        end
      end
    end
  end
end
