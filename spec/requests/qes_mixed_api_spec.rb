# frozen_string_literal: true

require 'rails_helper'

# Smíšená obálka přes API (SPEC § 4.6): pořadí se hlídá i nad výsledným
# snapshotem obálky (šablona uložená s vypnutým QES, sloučené role) a chyba
# se vrací jako 422 s textem, ne 500.
RSpec.describe 'QES mixed signers API', type: :request do
  before { QesHelpers.configure! }

  def headers_for(template)
    { 'X-Auth-Token' => template.author.access_token.token }
  end

  def submitters_for(template)
    template.submitters.map { |item| { email: "#{item['uuid']}@example.test", role: item['name'] } }
  end

  it 'creates a submission with a plain signer before a certificate signer' do
    template = QesHelpers.build_qes_submission(count: 2, qes_submitter_indexes: [1]).template

    expect do
      post "/api/templates/#{template.id}/submissions", headers: headers_for(template), as: :json,
                                                        params: { send_email: false, submitters: submitters_for(template) }
    end.to change(Submission, :count).by(1)

    expect(response).to have_http_status(:ok)
    expect(Submission.order(:id).last.submitters_order).to eq('preserved')
  end

  it 'returns 422 when the snapshot puts a plain signer after a certificate signer' do
    Qes::Config[:enabled] = false
    template = QesHelpers.build_qes_submission(count: 2, qes_submitter_indexes: [0]).template
    Qes::Config[:enabled] = true

    expect do
      post "/api/templates/#{template.id}/submissions", headers: headers_for(template), as: :json,
                                                        params: { send_email: false, submitters: submitters_for(template) }
    end.not_to change(Submission, :count)

    expect(response).to have_http_status(:unprocessable_content)
    expect(response.parsed_body['error']).to include(I18n.t('qes.error.qes_signers_must_be_last'))
  end

  it 'returns 422 from the emails path when the snapshot puts a plain signer after a certificate signer' do
    Qes::Config[:enabled] = false
    template = QesHelpers.build_qes_submission(count: 2, qes_submitter_indexes: [0]).template
    Qes::Config[:enabled] = true

    expect do
      post "/api/templates/#{template.id}/submissions", headers: headers_for(template), as: :json,
                                                        params: { send_email: false, emails: 'first@example.test' }
    end.not_to change(Submission, :count)

    expect(response).to have_http_status(:unprocessable_content)
    expect(response.parsed_body['error']).to include(I18n.t('qes.error.qes_signers_must_be_last'))
  end

  it 'returns 422 when merged roles would merge a qes field with another field' do
    template = QesHelpers.build_qes_submission(count: 2, qes_submitter_indexes: [1]).template
    plain, certificate = template.submitters
    fields = template.fields.map do |field|
      next field.merge('name' => 'Podpis') if field['type'] == 'qes'
      next field.merge('name' => 'Podpis') if field['submitter_uuid'] == plain['uuid'] && field['type'] == 'text'

      field
    end
    template.update!(fields:)

    expect do
      post "/api/templates/#{template.id}/submissions", headers: headers_for(template), as: :json,
                                                        params: { send_email: false,
                                                                  submitters: [{ email: 'both@example.test',
                                                                                 roles: [plain['name'], certificate['name']] }] }
    end.not_to change(Submission, :count)

    expect(response).to have_http_status(:unprocessable_content)
    expect(response.parsed_body['error']).to include('cannot be merged')
  end
end
