# frozen_string_literal: true

require 'rails_helper'

# Řetězení QES podpisů (SPEC § 4.6, § 7.1): druhý signer podepisuje finální
# PDF prvního jako novou inkrementální revizi; předchozí podpisy zůstávají INTACT.
RSpec.describe 'QES chained signatures' do
  before do
    QesHelpers.configure!
    Qes::Config[:seal_pkcs_path] = QesHelpers.pki_path('signer-ades.p12').to_s
    Qes::Config[:seal_pkcs_password] = 'test'
  end

  def sign!(submission, index, field_index: 0, complete: true)
    submitter = submission.submitters.order(:id).to_a[index]
    field = Qes.template_fields(submission).select do |f|
      f['submitter_uuid'] == submitter.uuid && f['type'] == 'qes'
    end[field_index]
    session = create(:qes_session, submitter:, submission:, field_uuid: field['uuid'],
                                   account: submission.account)
    provider = Qes::Providers::Mock.new(session, pkcs_path: QesHelpers.pki_path('signer-ades.p12').to_s,
                                                 password: 'test')

    provider.sign!(submitter, field)
    submitter.update!(completed_at: Time.current) if complete
    submission.reload

    [submission.submitters.order(:id).to_a[index], session.reload]
  end

  # Smíšená šablona: první signer kreslí podpis, druhý podepisuje QES.
  # Pole v `submission.template_fields` se mění přímo; validace šablony se
  # v tomto specu netestuje (ta má vlastní modelové specy).
  def mixed_submission
    submission = QesHelpers.build_qes_submission(count: 2)
    first = submission.submitters.order(:id).first
    fields = submission.template_fields.map do |field|
      next field unless field['submitter_uuid'] == first.uuid && field['type'] == 'qes'

      field.merge('type' => 'signature', 'name' => 'Drawn signature')
    end
    submission.update!(template_fields: fields)

    signature_field = fields.find { |field| field['submitter_uuid'] == first.uuid && field['type'] == 'signature' }
    text_field = fields.find { |field| field['submitter_uuid'] == first.uuid && field['type'] == 'text' }
    blob = ActiveStorage::Blob.create_and_upload!(
      io: Rails.root.join('spec/fixtures/sample-image.png').open,
      filename: 'signature.png', content_type: 'image/png'
    )
    attachment = ActiveStorage::Attachment.create!(blob:, name: 'attachments', record: first)
    first.update!(values: first.values.merge(signature_field['uuid'] => attachment.uuid,
                                             text_field['uuid'] => 'Graphical signer text'),
                  completed_at: Time.current)

    [submission, first]
  end

  it 'chains a QES signer on a completed graphical signer' do
    allow(Accounts).to receive(:load_signing_pkcs).and_return(nil)

    QesHelpers.with_crl_server do
      submission, first = mixed_submission
      second = submission.submitters.order(:id).last
      field = Qes.template_fields(submission).find do |item|
        item['submitter_uuid'] == second.uuid && item['type'] == 'qes'
      end
      session = create(:qes_session, submitter: second, submission:, account: submission.account,
                                     field_uuid: field['uuid'])
      provider = Qes::Providers::Mock.new(session, pkcs_path: QesHelpers.pki_path('signer-ades.p12').to_s,
                                                   password: 'test')

      provider.sign!(second, field)

      expect(session.reload.state).to eq('completed')
      tbs_text = Pdfium::Document.open_io(StringIO.new(session.tbs_document.download)) { |pdf| pdf.get_page(0).text }
      expect(tbs_text).to include('Graphical signer text')

      final = session.final_document.download
      report = Qes::Validator.call(final, trust_roots: QesHelpers.trust_roots)
      expect(report[:intact]).to be true
      expect(report[:coverage]).to eq('full')

      second.update!(completed_at: Time.current)
      documents = Submissions::GenerateResultAttachments.call(second)
      expect(documents.map(&:download)).to eq([final])
      combined = Submissions::GenerateCombinedAttachment.call(second)
      expect(combined.download).to eq(final)
      expect(first.reload.documents).to be_present
    end
  end

  it 'completes a later signer when an intact earlier DocTS is no longer trusted' do
    allow(Qes::Ltv).to receive(:fetch_first_crl).and_return(QesHelpers.crl)
    Qes::Config[:tsa_url] = 'http://tsa.test'
    old_certificate = QesHelpers.self_signed_tsa_certificate
    allow(Qes).to receive(:tsa_trust_roots).and_return([old_certificate])
    stub_tsa!(certificate: old_certificate)
    submission = QesHelpers.build_qes_submission(count: 2)
    _first, first_session = sign!(submission, 0)
    allow(Qes).to receive(:tsa_trust_roots).and_return([QesHelpers.tsa_root_certificate])
    stub_tsa!

    _second, second_session = sign!(submission, 1)

    expect(second_session.state).to eq('completed')
    expect(second_session.doc_timestamp_state).to eq('applied')
    expect(second_session.validation_report['validation_scope']).to eq('current_revision')
    old_timestamp = second_session.validation_report['signatures'].find { |s| s['kind'] == 'timestamp' }
    expect(old_timestamp).to include('intact' => true, 'tsa_trusted' => false, 'verification_scope' => 'integrity')
    expect(old_timestamp['timestamp_time']).to be_nil
    expect(Qes::Validator.accepted_signature?(old_timestamp.symbolize_keys)).to be false
    expect(second_session.validation_report['doc_timestamp']).to include('tsa_trusted' => true,
                                                                         'verification_scope' => 'full')
    expect(second_session.validation_report['doc_timestamp']['timestamp_time']).to be_present
    expect(second_session.validation_report['signer_validation']).to include('time_source' => 'timestamp')
    expect(second_session.tbs_document.download).to start_with(first_session.final_document.download)

    # Běžný veřejný validátor nadále vyžaduje důvěryhodnost všech revizí.
    report = Qes::Validator.call(second_session.final_document.download, trust_roots: QesHelpers.trust_roots)
    expect(report[:ok]).to be false
  end

  it 'rejects an untrusted new DocTS while completing a later signer' do
    allow(Qes::Ltv).to receive(:fetch_first_crl).and_return(QesHelpers.crl)
    submission = QesHelpers.build_qes_submission(count: 2)
    sign!(submission, 0)
    Qes::Config[:tsa_url] = 'http://tsa.test'
    allow(Qes).to receive(:tsa_trust_roots).and_return([QesHelpers.tsa_root_certificate])
    stub_tsa!
    allow(Qes::DocTimestamp).to receive(:apply) do |pdf, **|
      [QesHelpers.append_timestamp(pdf, certificate: QesHelpers.self_signed_tsa_certificate), 'applied']
    end

    expect { sign!(submission, 1) }
      .to raise_error(Qes::ClientError) { |error| expect(error.code).to eq(:validation_failed) }
    expect(QesSession.completed.where(submission:).count).to eq(1)
  end

  it 'chains the next TBS on the previous final document and keeps all signatures intact' do
    QesHelpers.with_crl_server do
      submission = QesHelpers.build_qes_submission(count: 2)

      first, first_session = sign!(submission, 0)
      _second, second_session = sign!(submission, 1)

      manifest = first_session.tbs_document.blob.metadata.fetch('qes_document_manifest')
      expect(manifest).to eq(Qes::TbsDocument.manifest_for(submission))
      expect(second_session.tbs_document.blob.metadata['qes_document_manifest']).to eq(manifest)
      first_final = first_session.final_document.download
      second_tbs = second_session.tbs_document.download
      second_final = second_session.final_document.download

      # Druhá revize začíná přesně prvním finálním PDF (žádná přestavba stránek).
      expect(second_tbs.byteslice(0, first_final.bytesize)).to eq(first_final)

      report = Qes::Validator.call(second_final, trust_roots: QesHelpers.trust_roots)

      expect(report[:intact]).to be true
      expect(report[:trusted]).to be true
      expect(report[:coverage]).to eq('full')
      expect(report[:signatures].size).to eq(4)

      # První session zůstává platná (podpis appky + pečeť).
      expect(HexaPDF::Document.new(io: StringIO.new(first_final)).signatures.to_a.size).to eq(2)
    end
  end

  it 'lets the same submitter sign twice with the same certificate' do
    QesHelpers.with_crl_server do
      submission = QesHelpers.build_qes_submission(qes_fields_per_submitter: 2)
      submitter = submission.submitters.order(:id).first
      fields = Qes.template_fields(submission).select do |f|
        f['submitter_uuid'] == submitter.uuid && f['type'] == 'qes'
      end

      _first, first_session = sign!(submission, 0, field_index: 0, complete: false)
      _second, second_session = sign!(submission, 0, field_index: 1, complete: false)

      manifest = first_session.tbs_document.blob.metadata.fetch('qes_document_manifest')
      expect(manifest).to eq(Qes::TbsDocument.manifest_for(submission))
      expect(second_session.tbs_document.blob.metadata['qes_document_manifest']).to eq(manifest)
      first_final = first_session.final_document.download
      second_tbs = second_session.tbs_document.download
      second_final = second_session.final_document.download

      # Druhý TBS navazuje na první finální PDF téhož podepisujícího.
      expect(second_tbs.byteslice(0, first_final.bytesize)).to eq(first_final)

      report = Qes::Validator.call(second_final, trust_roots: QesHelpers.trust_roots)

      expect(report[:intact]).to be true
      expect(report[:coverage]).to eq('full')
      expect(report[:signatures].size).to eq(4)

      expect(submitter.reload.values.values_at(*fields.map { |f| f['uuid'] })).to eq(
        [first_session.reload.value_token, second_session.reload.value_token]
      )

      # Výsledný dokument podepisujícího je poslední revize se všemi podpisy.
      submitter.update!(completed_at: Time.current)
      documents = Qes::ResultAttachments.call(submitter)

      expect(documents.map(&:download).join).to eq(second_final)
    end
  end

  it 'draws values and the stamp on the globally indexed page for multiple attachments' do
    QesHelpers.with_crl_server do
      submission = QesHelpers.build_qes_submission(count: 2, attachment_count: 2, field_types: [],
                                                  qes_attachment_index: 1)

      _first, first_session = sign!(submission, 0)
      _second, second_session = sign!(submission, 1)

      first_attachment, second_attachment = submission.template_schema.pluck('attachment_uuid')

      expect(Qes::TbsDocument.page_offsets(submission)).to eq(
        first_attachment => 0, second_attachment => 1
      )

      base = HexaPDF::Document.new(io: StringIO.new(first_session.final_document.download))
      tbs = HexaPDF::Document.new(io: StringIO.new(second_session.tbs_document.download))

      # Pečeť druhého signera je appearance widgetu na globální stránce 1
      # (druhá příloha); obsahy stránek se nemění (SPEC § 7.1).
      expect(tbs.pages[0][:Annots].to_a.size).to eq(base.pages[0][:Annots].to_a.size)
      expect(tbs.pages[1][:Annots].to_a.size).to eq(base.pages[1][:Annots].to_a.size + 1)
      expect(tbs.pages[1][:Annots].to_a.last.appearance).to be_a(HexaPDF::Type::Form)
    end
  end
  it 'uses only included documents for offsets and chained field rendering' do
    submission = QesHelpers.build_qes_submission(attachment_count: 2, qes_attachment_index: 1)
    submitter = submission.submitters.first
    excluded, included = submission.template_schema.pluck('attachment_uuid')
    text_fields = Qes.template_fields(submission).select { |field| field['type'] == 'text' }
    condition_field = text_fields.first
    schema = submission.template_schema.deep_dup
    schema.first['conditions'] = [{ 'field_uuid' => condition_field['uuid'], 'action' => 'not_empty' }]
    submission.update!(template_schema: schema)
    submitter.update!(values: { text_fields.last['uuid'] => 'Included contract' })

    expect(Submissions.filtered_conditions_schema(submission).pluck('attachment_uuid')).to eq([included])
    expect(Qes::TbsDocument.page_offsets(submission)).to eq(included => 0)
    base = Qes::TbsDocument.merged_document(submitter)
    expect(base.pages.size).to eq(1)

    pdfs = Submissions::GenerateResultAttachments.generate_pdfs(
      submitter, base:, page_offsets: Qes::TbsDocument.page_offsets(submission)
    )
    expect(pdfs.keys).to eq([included])
    expect(pdfs).not_to have_key(excluded)

    field = Qes.template_fields(submission).find { |f| f['type'] == 'qes' }
    tbs = Qes::TbsDocument.build(submitter, field, identity: QesHelpers.stamp_identity)
    text = Pdfium::Document.open_io(StringIO.new(tbs)) { |pdf| pdf.get_page(0).text }
    expect(text).to include('Included contract')
    expect(QesHelpers.stamp_text(tbs)).to include(I18n.t('qes.stamp.title', locale: submitter.account.locale))
  end
end
