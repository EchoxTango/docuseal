# frozen_string_literal: true

module Qes
  # Pořadí podepisujících v obálce s polem `qes` (SPEC § 4.6). Smíšená obálka
  # je dovolená: podepisující bez pole `qes` (prohlížeč) jdou před všemi
  # podepisujícími s polem `qes`. Řetězení QES revizí začíná u prvního
  # podepisujícího certifikátem a dokument se od té chvíle nepřestavuje;
  # obyčejný podpis po něm by upstream generátor importem stránek zahodil
  # i s kryptografickým podpisem.
  #
  # Pozice je explicitní `order`, jinak index v původním seznamu včetně
  # diváků, stejně jako `Submitters.current_submitter_order?`. Stejná pravidla
  # platí pro šablonu (`Template`) i pro snapshot obálky (`Submission`).
  module SigningOrder
    module_function

    # [[submitter, pozice], ...] bez diváků.
    def signers(submitters)
      Array(submitters).each_with_index.filter_map do |submitter, index|
        next if submitter['is_viewer']

        [submitter, (submitter['order'].presence || index).to_i]
      end
    end

    def qes_signer?(submitter, fields)
      Array(fields).any? { |field| field['submitter_uuid'] == submitter['uuid'] && field['type'] == 'qes' }
    end

    # Klíče chyb (`qes.error.*`); prázdné pole = pořadí je v pořádku.
    # `order_mode` je `preferences['submitters_order']` šablony, nebo
    # `submitters_order` obálky.
    def violations(submitters, fields, order_mode: nil)
      return [] if Array(fields).none? { |field| field['type'] == 'qes' }

      items = signers(submitters)
      errors = []

      first_qes = items.filter_map { |submitter, position| position if qes_signer?(submitter, fields) }.min
      if first_qes && items.any? { |submitter, position| !qes_signer?(submitter, fields) && position >= first_qes }
        errors << 'qes_signers_must_be_last'
      end

      return errors if items.size <= 1

      positions = items.map(&:last)
      errors << 'qes_parallel_signers_not_allowed' if positions.size != positions.uniq.size

      unless order_mode.to_s == 'preserved' || items.all? { |submitter, _position| submitter['order'].present? }
        errors << 'qes_signing_order_required'
      end

      errors
    end

    # Validace obálky (`errors[:base]` s klíči `qes_*`) se při vzniku obálky
    # vrací jako `Submissions::CreateFromSubmitters::BaseError`, kterou UI
    # i API už překládají na 422 s textem (ne 500).
    def raise_as_base_error!(error)
      record = error.record
      raise error unless Qes.enabled? && record.is_a?(::Submission) && record.errors.present? &&
                         record.errors.all? { |item| item.message.to_s.start_with?('qes_') }

      message = record.errors.map { |item| I18n.t("qes.error.#{item.message}", default: item.message) }.to_sentence
      raise ::Submissions::CreateFromSubmitters::BaseError, message
    end
  end
end
