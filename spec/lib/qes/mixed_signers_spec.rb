# frozen_string_literal: true

require 'rails_helper'

# Smíšená obálka (SPEC § 4.6): obyčejné podpisy v prohlížeči před podpisy
# certifikátem. První certifikátový podepisující staví TBS z dokumentů
# posledního dokončeného obyčejného podepisujícího; od té chvíle se dokument
# nepřestavuje. Dokončení bez vlastního certifikátového podpisu i upstream
# generování výstupů jsou po prvním certifikátovém podpisu odmítnuty.
RSpec.describe 'QES mixed signers' do
  before do
    QesHelpers.configure!
    create(:encrypted_config, key: EncryptedConfig::ESIGN_CERTS_KEY,
                              value: GenerateCertificate.call.transform_values(&:to_pem))
    allow(Qes::Ltv).to receive(:fetch_first_crl).and_return(QesHelpers.crl)
  end

  def build_mixed_submission(count: 2, qes_submitter_indexes: [1])
    QesHelpers.build_qes_submission(count:, qes_submitter_indexes:)
  end

  def qes_field(submission, submitter)
    Qes.template_fields(submission).find { |f| f['submitter_uuid'] == submitter.uuid && f['type'] == 'qes' }
  end

  def sign_with_certificate!(submission, submitter)
    field = qes_field(submission, submitter)
    session = create(:qes_session, submitter:, submission:, field_uuid: field['uuid'], account: submission.account)
    provider = Qes::Providers::Mock.new(session, pkcs_path: QesHelpers.pki_path('signer-ades.p12').to_s,
                                                password: 'test')

    provider.sign!(submitter, field)
    submitter.reload.update!(completed_at: Time.current)

    session.reload
  end

  # Obyčejný podepisující dokončí jako v upstreamu: hodnoty + `completed_at` +
  # výsledné dokumenty (ProcessSubmitterCompletionJob).
  def complete_plain!(submitter)
    submitter.update!(completed_at: Time.current)
    Submissions::GenerateResultAttachments.call(submitter)
  end

  # Nakreslený podpis obyčejného podepisujícího: pole `signature` v šabloně
  # i ve snapshotu obálky, hodnota = uuid obrázkové přílohy.
  def add_drawn_signature!(submission, submitter)
    attachment_uuid = submission.template.schema.first['attachment_uuid']
    field = {
      'uuid' => SecureRandom.uuid, 'submitter_uuid' => submitter.uuid, 'name' => 'Signature',
      'type' => 'signature', 'required' => true, 'preferences' => {},
      'areas' => [{ 'x' => 0.5, 'y' => 0.8, 'w' => 0.3, 'h' => 0.06, 'attachment_uuid' => attachment_uuid, 'page' => 0 }]
    }
    submission.template.update!(fields: submission.template.fields + [field])
    submission.update!(template_fields: submission.template_fields + [field])

    blob = ActiveStorage::Blob.create_and_upload!(io: Rails.root.join('spec/fixtures/sample-image.png').open,
                                                  filename: 'signature.png', content_type: 'image/png')
    image = ActiveStorage::Attachment.create!(blob:, name: 'attachments', record: submitter)
    submitter.update!(values: submitter.values.merge(field['uuid'] => image.uuid))
  end

  def validate(pdf)
    Qes::Validator.call(pdf, trust_roots: QesHelpers.trust_roots)
  end

  it 'builds the certificate TBS on the completed plain signer documents and keeps the signature intact' do
    submission = build_mixed_submission
    plain, signer = submission.submitters.order(:id).to_a

    expect(complete_plain!(plain)).to be_present
    expect(Submissions::EnsureResultGenerated).to receive(:call).with(plain).and_call_original

    session = sign_with_certificate!(submission, signer)

    expect(session.state).to eq('completed')
    expect(session.validation_report['ok']).to be true

    final = session.final_document.download
    report = validate(final)
    expect(report[:intact]).to be true
    expect(report[:trusted]).to be true
    expect(report[:coverage]).to eq('full')
    expect(report[:signatures].size).to eq(2)

    # Výsledné přílohy posledního (certifikátového) podepisujícího jsou finální
    # blob bez přestavby; upstream combined by import stránek podpis zahodil.
    expect(Submissions::GenerateResultAttachments.call(signer.reload).map(&:download)).to eq([final])
    expect(Submissions::GenerateCombinedAttachment.call(signer).download).to eq(final)
  end

  it 'chains a second certificate signer after a plain signer with a drawn signature' do
    submission = build_mixed_submission(count: 3, qes_submitter_indexes: [1, 2])
    plain, first, second = submission.submitters.order(:id).to_a
    add_drawn_signature!(submission, plain)
    complete_plain!(plain)

    first_session = sign_with_certificate!(submission, first)
    second_session = sign_with_certificate!(submission, second)

    first_final = first_session.final_document.download
    second_final = second_session.final_document.download

    # Druhá certifikátová revize začíná přesně prvním finálním PDF.
    expect(second_session.tbs_document.download.byteslice(0, first_final.bytesize)).to eq(first_final)

    report = validate(second_final)
    expect(report[:intact]).to be true
    expect(report[:trusted]).to be true
    expect(report[:coverage]).to eq('full')
    expect(report[:signatures].size).to eq(4)

    # Nakreslený podpis obyčejného podepisujícího je vykreslený ve stránce
    # (obrázek), kryje ho oba certifikátové podpisy.
    page = HexaPDF::Document.new(io: StringIO.new(second_final)).pages.first
    xobjects = page.resources[:XObject]&.each&.map { |_name, xobject| xobject } || []
    expect(xobjects.select { |xobject| xobject[:Subtype] == :Image }).not_to be_empty
  end

  it 'does not leave a provisional completion time on the certificate signer' do
    submission = build_mixed_submission
    plain, signer = submission.submitters.order(:id).to_a
    complete_plain!(plain)

    pdf = Qes::TbsDocument.merged_document(signer)

    expect(pdf.pages.size).to eq(1)
    expect(signer.completed_at).to be_nil
    expect(signer.reload.completed_at).to be_nil
  end

  it 'restores the completion time when the merged document fails' do
    submission = build_mixed_submission
    _plain, signer = submission.submitters.order(:id).to_a
    allow(Submissions::GenerateCombinedAttachment).to receive(:build_combined_pdf).and_raise(ArgumentError, 'boom')

    expect { Qes::TbsDocument.merged_document(signer) }.to raise_error(ArgumentError, 'boom')
    expect(signer.completed_at).to be_nil
  end

  it 'rejects completing a plain signer after a certificate signature exists' do
    submission = build_mixed_submission
    plain, signer = submission.submitters.order(:id).to_a

    sign_with_certificate!(submission, signer)

    expect { plain.update!(completed_at: Time.current) }
      .to raise_error(Submitters::SubmitValues::ValidationError, /Certificate signature is required/)
  end

  it 'rejects completing a signer who skipped an optional certificate field after a certificate signature' do
    submission = build_mixed_submission(count: 3, qes_submitter_indexes: [1, 2])
    plain, first, second = submission.submitters.order(:id).to_a
    optional = submission.template_fields.map do |field|
      field['submitter_uuid'] == second.uuid && field['type'] == 'qes' ? field.merge('required' => false) : field
    end
    submission.update!(template_fields: optional)
    complete_plain!(plain)
    sign_with_certificate!(submission, first)

    expect { second.update!(completed_at: Time.current) }
      .to raise_error(Submitters::SubmitValues::ValidationError, /Certificate signature is required/)
  end

  it 'rejects completing the next signer while a certificate signature is in progress' do
    submission = build_mixed_submission(count: 3, qes_submitter_indexes: [1, 2])
    plain, first, second = submission.submitters.order(:id).to_a
    optional = submission.template_fields.map do |field|
      field['submitter_uuid'] == second.uuid && field['type'] == 'qes' ? field.merge('required' => false) : field
    end
    submission.update!(template_fields: optional)
    complete_plain!(plain)
    create(:qes_session, submitter: first, submission:, field_uuid: qes_field(submission, first)['uuid'],
                         account: submission.account, state: 'awaiting_signature', expires_at: 1.hour.from_now)

    expect { second.update!(completed_at: Time.current) }
      .to raise_error(Submitters::SubmitValues::ValidationError, /Certificate signature is required/)
  end

  it 'refuses upstream PDF generation after a certificate signature' do
    submission = build_mixed_submission
    plain, signer = submission.submitters.order(:id).to_a
    complete_plain!(plain)
    sign_with_certificate!(submission, signer)

    expect { Submissions::GenerateCombinedAttachment.call(plain) }
      .to raise_error(Qes::Error, /not allowed after a certificate signature/)
    expect { Submissions::GenerateResultAttachments.call(plain) }
      .to raise_error(Qes::Error, /not allowed after a certificate signature/)
  end
end
