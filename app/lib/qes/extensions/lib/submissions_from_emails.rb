# frozen_string_literal: true

module Qes
  module Extensions
    module Lib
      module SubmissionsFromEmails
        # Druhá cesta vzniku obálky (API `emails`/`email`): validace pořadí
        # (`Qes::SigningOrder`) se vrací jako `BaseError` → 422, ne 500.
        def create_from_emails(...)
          super
        rescue ActiveRecord::RecordInvalid => e
          Qes::SigningOrder.raise_as_base_error!(e)
        end
      end
    end
  end
end
