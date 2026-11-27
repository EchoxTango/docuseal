# frozen_string_literal: true

module Qes
  module Extensions
    module Lib
      module CreateFromSubmitters
        # Validace pořadí obálky (`Qes::SigningOrder`) se vrací jako
        # `BaseError`, kterou UI i API už překládají na 422 s textem.
        def call(...)
          super
        rescue ActiveRecord::RecordInvalid => e
          raise e unless Qes.enabled? && qes_submission_error?(e.record)

          raise ::Submissions::CreateFromSubmitters::BaseError,
                e.record.errors.map { |item| I18n.t("qes.error.#{item.message}", default: item.message) }.to_sentence
        end

        def merge_submitters_and_fields(submitter_attrs, template_submitters, template_fields)
          reject_qes_field_merge!(submitter_attrs, template_submitters, template_fields) if Qes.enabled?

          super(submitter_attrs, template_submitters, template_fields.deep_dup)
        end

        def assign_field_attrs(field, attrs)
          # `required` i `level` QES pole jsou zmrazené ve snapshotu submissionu
          # (N1, #16); API je nesmí změnit. Čtou se ze submissionu, ne ze
          # šablony: při vzniku je snapshot zkopírovaný z šablony a pak už se
          # nemění, takže úprava šablony ani API nemá na rozběhnutou submission
          # vliv.
          # `QES_ENABLED=false` je feature gate (nález #10): s vypnutým QES
          # platí upstream pravidlo a hodnota z API se použije.
          snapshot_required = field['required']
          snapshot_level = field.dig('preferences', 'level')
          result = super

          return result unless Qes.enabled? && field['type'] == 'qes'

          field['required'] = snapshot_required if attrs.key?('required')

          if attrs['preferences'].present?
            preferences = (field['preferences'] || {}).except('level')
            preferences['level'] = snapshot_level if snapshot_level.present?
            field['preferences'] = preferences.presence
          end

          result
        end

        private

        def qes_submission_error?(record)
          record.is_a?(::Submission) && record.errors.present? &&
            record.errors.all? { |item| item.message.to_s.start_with?('qes_') }
        end

        # Upstream slučuje pole sloučených rolí podle názvu bez ohledu na typ:
        # `qes` pole by tiše zmizelo (nebo pohltilo obyčejný podpis) a obálka
        # by ztratila požadavek na certifikát. Takové sloučení se odmítne.
        def reject_qes_field_merge!(submitter_attrs, template_submitters, template_fields)
          role_uuids = Array(submitter_attrs[:roles]).filter_map do |role|
            template_submitters.find { |e| e['name'].to_s.casecmp(role.to_s).zero? }&.dig('uuid')
          end

          groups = template_fields.select { |f| role_uuids.include?(f['submitter_uuid']) && f['name'].present? }
                                  .group_by { |f| f['name'] }

          return unless groups.values.any? { |fields| fields.size > 1 && fields.any? { |f| f['type'] == 'qes' } }

          raise ::Submissions::CreateFromSubmitters::BaseError, 'QES fields cannot be merged with other fields'
        end
      end
    end
  end
end
