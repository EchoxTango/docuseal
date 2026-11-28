# frozen_string_literal: true

module Qes
  module Extensions
    module Lib
      module GenerateResultAttachments
        # Rozhoduje dokončená QES session, ne šablona (nález #3): volitelné
        # `qes` pole bez podpisu musí dostat upstream PDF, ne prázdný výsledek.
        # `Qes.enabled?` zůstává feature gate — s vypnutým QES se QES kód nespouští.
        def call(submitter)
          return super unless Qes.enabled? && submitter.qes_sessions.completed.exists?

          Qes::ResultAttachments.call(submitter)
        end

        # TBS se staví před dokončením submittera, takže `submitter.completed_at`
        # je nil a upstream porovnání `completed_at <= submitter.completed_at`
        # spadne. Pro rozpracovaného submittera bereme všechny dokončené
        # předchůdce; jejich pořadí vynucuje preserved order (SPEC § 4.6).
        def find_last_submitter(submission, submitter: nil)
          return super unless Qes.enabled? && submitter && submitter.completed_at.nil?

          submission.submitters.select(&:completed_at?)
                    .reject { |item| item.id == submitter.id }
                    .max_by(&:completed_at)
        end
      end
    end
  end
end
