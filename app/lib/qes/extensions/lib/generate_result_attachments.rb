# frozen_string_literal: true

module Qes
  module Extensions
    module Lib
      module GenerateResultAttachments
        # Rozhoduje dokončená QES session, ne šablona (nález #3): volitelné
        # `qes` pole bez podpisu musí dostat upstream PDF, ne prázdný výsledek.
        # `Qes.enabled?` zůstává feature gate — s vypnutým QES se QES kód nespouští.
        # Po prvním podpisu certifikátem je upstream generování (import stránek)
        # zakázané: zahodilo by kryptografické podpisy (SPEC § 4.6).
        def call(submitter)
          return super unless Qes.enabled?
          return Qes::ResultAttachments.call(submitter) if submitter.qes_sessions.completed.exists?

          Qes::ResultAttachments.ensure_upstream_allowed!(submitter)

          super
        end
      end
    end
  end
end
