# frozen_string_literal: true

require 'pathname'

# Pomocné metody pro QES testy: fixtures z hlavního repa (`test/certs/pki`)
# a lokální HTTP server s CRL (certifikáty mají CRL DP na 127.0.0.1:8765).
module QesHelpers
  # `build_qes_submission` se volá i z factory (`:qes_session`), kde `self` není example
  # ale FactoryBot evaluator — proto `allow` potřebujeme i na úrovni modulu.
  extend RSpec::Mocks::ExampleMethods

  TEST_DIR = Pathname.new(ENV['QES_TEST_DIR'] || File.expand_path('../../../test', __dir__))
  CRL_PORT = 8765

  module_function

  def pki_path(*parts)
    TEST_DIR.join('certs', 'pki', *parts)
  end

  def pkcs12(name = 'signer-ades.p12', password = 'test')
    OpenSSL::PKCS12.new(pki_path(name).binread, password)
  end

  def certificate(name = 'signer-ades.crt')
    OpenSSL::X509::Certificate.new(pki_path(name).read)
  end

  # Identita do pečeti z certifikátu (CN + první SAN e-mail).
  def stamp_identity(pkcs = pkcs12)
    Qes::CertificateInfo.new(pkcs.certificate).stamp_identity
  end

  # Certifikát bez QCStatements (nekvalifikovaný) z fixtures.
  def unqualified_certificate
    OpenSSL::X509::Certificate.new(TEST_DIR.join('certs', 'signer.cert.pem').read)
  end

  def crl
    OpenSSL::X509::CRL.new(pki_path('root.crl').binread)
  end

  def trust_roots
    [OpenSSL::X509::Certificate.new(pki_path('root.crt').read)]
  end

  def chain(p12 = pkcs12)
    (p12.ca_certs || []).map(&:to_der)
  end

  # Vytvoří submittera se šablonou, která má pole typu `qes` (jeden podepisující).
  def build_qes_submitter(account: nil, level: 'ades')
    build_qes_submission(account:, level:).submitters.order(:id).first
  end

  # PNG náhledy stránek jsou ~97 % ceny `create(:template)` (render v 200 DPI +
  # libvips + ActiveStorage upload) a QES specy je nikdy nečtou — TBS se staví
  # z dokumentu samotného. `number_of_pages` se počítá dál.
  #
  # Záměrně stub v supportu, ne `previews:` transient ve `spec/factories/templates.rb`:
  # factory je upstream soubor a fork ho nemodifikuje (docs/08, docs/18).
  def without_page_previews
    RSpec::Mocks.with_temporary_scope do
      allow(Templates::ProcessDocument).to receive(:generate_document_preview_images).and_return([])
      yield
    end
  end

  # Vytvoří submission s N signery; každý má vlastní pole `qes` a striktní
  # pořadí (`submitters_order: preserved`, SPEC § 4.6). `qes_submitter_indexes`
  # omezí pole `qes` na vybrané signery (smíšená obálka: ostatní podepisují
  # v prohlížeči a musí být v pořadí před nimi).
  def build_qes_submission(account: nil, level: 'ades', count: 1, attachment_count: 1,
                           field_types: %w[text], qes_attachment_index: 0,
                           qes_fields_per_submitter: 1, qes_submitter_indexes: nil)
    account ||= FactoryBot.create(:account)
    user = FactoryBot.create(:user, account:)
    template = without_page_previews do
      FactoryBot.create(:template, account:, author: user, only_field_types: field_types,
                                      submitter_count: count, attachment_count:)
    end
    attachment_uuid = template.schema[qes_attachment_index]['attachment_uuid']

    template.preferences = template.preferences.merge('submitters_order' => 'preserved') if count > 1

    template.fields += template.submitters.each_with_index.flat_map do |submitter, index|
      next [] if qes_submitter_indexes && qes_submitter_indexes.exclude?(index)

      Array.new(qes_fields_per_submitter) do |field_index|
        {
          'uuid' => SecureRandom.uuid,
          'submitter_uuid' => submitter['uuid'],
          'name' => ["QES signature #{index + 1}", (field_index + 1)].compact.join(' '),
          'type' => 'qes',
          'required' => true,
          'preferences' => { 'level' => level },
          'areas' => [
            { 'x' => 0.1, 'y' => 0.8 - (field_index * 0.1), 'w' => 0.3, 'h' => 0.06,
              'attachment_uuid' => attachment_uuid, 'page' => 0 }
          ]
        }
      end
    end
    template.save!

    submission = FactoryBot.create(:submission, template:, account:)

    template.submitters.each do |item|
      # Podpisové scénáře začínají s vyplněnými povinnými texty.
      values = template.fields.each_with_object({}) do |field, acc|
        next unless field['submitter_uuid'] == item['uuid'] && field['type'] == 'text' && field['required']

        acc[field['uuid']] = 'Test signer'
      end

      FactoryBot.create(:submitter, submission:, account_id: account.id, uuid: item['uuid'], values:)
    end

    submission
  end

  # Text z appearance streamu posledního podpisového pole (widget pečeti,
  # SPEC § 7.1); v obsahu stránky už pečeť není.
  def stamp_text(pdf_bytes)
    document = HexaPDF::Document.new(io: StringIO.new(pdf_bytes))
    field = document.acro_form.each_field.select { |item| item.field_type == :Sig }.to_a.last
    form = field.each_widget.first.appearance
    processor = HexaPDF::Content::SmartTextExtractor::TextRunProcessor.new
    form.process_contents(processor)

    HexaPDF::Content::SmartTextExtractor.layout_text_runs(processor.text_runs, form.width, form.height)
  end

  # Podepsané PDF bez appky (stejná pipeline jako produkce): TBS → CMS →
  # PAdES; `seal: true` přidá inkrementální pečeť DocuSealu. Pro testy
  # ověření (docs/16) stačí `signed_pdf` bez LTV.
  def signed_pdf(pkcs: pkcs12, seal: false, submitter: nil, tsa_url: nil)
    submitter ||= build_qes_submitter
    field = submitter.submission.template_fields.find { |f| f['type'] == 'qes' }
    tbs_pdf = Qes::TbsDocument.build(submitter, field, identity: stamp_identity(pkcs))
    byte_range = Qes::TbsDocument.byte_range(tbs_pdf)
    data = Qes::TbsDocument.signed_data(StringIO.new(tbs_pdf), byte_range)
    prepared = Qes::CmsBuilder.prepare(data:, certificate: pkcs.certificate,
                                      chain: pkcs.ca_certs, signing_time: Time.now.utc)
    signature = pkcs.key.sign(OpenSSL::Digest.new('SHA256'), prepared[:signed_attrs_der])
    cms_der = Qes::CmsBuilder.complete(data:, signed_attrs_der: prepared[:signed_attrs_der],
                                        signature:, certificate: pkcs.certificate,
                                        chain: pkcs.ca_certs, tsa_url:)

    signed = Qes::Embed.call(tbs_pdf, cms_der)
    return signed unless seal

    Qes::Seal.apply(signed, submitter.account, submitter:, pkcs:)[0]
  end

  def self_signed_pkcs12
    key, certificate = self_signed_qc_sscd_certificate

    OpenSSL::PKCS12.create('test', 'test', key, certificate)
  end

  # CA cert (basicConstraints CA:TRUE) pro negativní test trustu (R2/K1).
  def self_signed_ca_pkcs12
    key = OpenSSL::PKey::RSA.new(2048)
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = OpenSSL::BN.rand(64)
    certificate.subject = OpenSSL::X509::Name.parse('/CN=Audit CA')
    certificate.issuer = certificate.subject
    certificate.public_key = key.public_key
    certificate.not_before = Time.current - 60
    certificate.not_after = Time.current + 1.day
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = certificate
    factory.issuer_certificate = certificate
    certificate.add_extension(factory.create_extension('basicConstraints', 'CA:TRUE', true))
    certificate.add_extension(factory.create_extension('keyUsage', 'keyCertSign,cRLSign', true))
    certificate.sign(key, OpenSSL::Digest.new('SHA256'))

    OpenSSL::PKCS12.create('test', 'ca', key, certificate)
  end

  # Nový list se stejným klíčem jako cert účtu (nález #12): jiné CN, podpisový
  # keyUsage, CA:FALSE. `to_der` se liší, veřejný klíč je stejný.
  def reissued_leaf(original, key:, cn: '/CN=Reissued')
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = OpenSSL::BN.rand(64)
    certificate.subject = OpenSSL::X509::Name.parse(cn)
    certificate.issuer = certificate.subject
    certificate.public_key = original.public_key
    certificate.not_before = Time.current - 60
    certificate.not_after = Time.current + 1.day
    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = certificate
    factory.issuer_certificate = certificate
    certificate.add_extension(factory.create_extension('basicConstraints', 'CA:FALSE', true))
    certificate.add_extension(factory.create_extension('keyUsage', 'digitalSignature', true))
    certificate.sign(key, OpenSSL::Digest.new('SHA256'))

    certificate
  end

  # Raw `/Contents` posledního podpisu (pro VRI klíč v DSS).
  def signature_contents(pdf_bytes)
    HexaPDF::Document.new(io: StringIO.new(pdf_bytes)).signatures.to_a.last[:Contents].to_s
  end

  # Testovací RFC 3161 token nad `io`/`byte_range` (PAdES-LTA testy).
  # `OpenSSL::PKCS7#data` je nil (stejně jako u DigiCert), takže testuje
  # i cestu s TSTInfo v `eContent` (SPEC § 7.6).
  def timestamp_token(io, byte_range, key: tsa_key, certificate: tsa_certificate, at: Time.current)
    digest = OpenSSL::Digest.new('SHA256')

    byte_range.each_slice(2) do |offset, length|
      io.pos = offset
      digest << io.read(length)
    end

    build_timestamp_token(digest.digest, key:, certificate:, at:)
  end

  # Skutečný RFC 3161 response nad imprintem HTTP požadavku. Kontrola v
  # DocTimestamp::Handler zůstává aktivní; žádné stuby dědičných metod.
  def stub_tsa!(url: 'http://tsa.test', key: QesHelpers.tsa_key, certificate: QesHelpers.tsa_certificate)
    stub_request(:post, url).to_return do |request|
      imprint = OpenSSL::Timestamp::Request.new(request.body).message_imprint
      token = QesHelpers.build_timestamp_token(imprint, key:, certificate:)

      { status: 200, body: QesHelpers.timestamp_response(token),
        headers: { 'Content-Type' => 'application/timestamp-reply' } }
    end
  end

  def timestamp_response(token)
    OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(0)]),
      OpenSSL::ASN1.decode(token)
    ]).to_der
  end

  # Vnější PDF může obsahovat libovolný token. Generátor útočných fixtures
  # záměrně nepoužívá produkční kontrolu důvěry při vytváření DocTS.
  def append_timestamp(pdf_bytes, key: tsa_key, certificate: tsa_certificate, at: Time.current, token: nil)
    handler_class = Class.new(Submissions::TimestampHandler) do
      define_method(:signature_size) { Qes::DocTimestamp::RESERVE }
      define_method(:sign) do |io, range|
        token || QesHelpers.timestamp_token(io, range, key:, certificate:, at:)
      end
    end
    pdf = HexaPDF::Document.new(io: StringIO.new(pdf_bytes))
    pdf.config['signature.signing_handler'][:test_tsa] = handler_class
    output = StringIO.new
    pdf.sign(output, handler: :test_tsa, tsa_url: 'http://tsa.test', write_options: { validate: false })

    output.string
  end

  def self_signed_tsa_certificate
    certificate = OpenSSL::X509::Certificate.new(tsa_certificate.to_der)
    certificate.issuer = certificate.subject
    certificate.sign(tsa_key, OpenSSL::Digest.new('SHA256'))

    certificate
  end

  def tsa_key
    tsa_key_and_certificate.first
  end

  def tsa_certificate
    tsa_key_and_certificate.last
  end

  def tsa_root_certificate
    tsa_root_key_and_certificate.last
  end

  # Testovací TSA klíče se generují jednou za proces, ne za každý example:
  # 2048bit RSA keygen je ~42 ms a sada ho volá 152× (docs/21 § 4). Certy
  # jsou jen testovací, takže sdílení mezi example je bezpečné.
  # `not_after` je záměrně +1 den (ne +1 h): `validator_spec` posouvá čas o
  # `leaf.not_after + 3600` a cachovaný cert by jinak byl expirovaný.
  TSA_KEYS = {}

  def tsa_root_key_and_certificate
    TSA_KEYS[:root] ||= begin
      key = OpenSSL::PKey::RSA.new(2048)
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = OpenSSL::BN.rand(64)
      certificate.subject = OpenSSL::X509::Name.parse('/C=CZ/O=QES Test/CN=Test TSA Root')
      certificate.issuer = certificate.subject
      certificate.public_key = key.public_key
      certificate.not_before = Time.current - 60
      certificate.not_after = Time.current + 365.days
      factory = OpenSSL::X509::ExtensionFactory.new
      factory.subject_certificate = certificate
      factory.issuer_certificate = certificate
      certificate.add_extension(factory.create_extension('basicConstraints', 'CA:TRUE', true))
      certificate.add_extension(factory.create_extension('keyUsage', 'keyCertSign,cRLSign', true))
      certificate.sign(key, OpenSSL::Digest.new('SHA256'))

      [key, certificate]
    end
  end

  def tsa_key_and_certificate
    TSA_KEYS[:tsa] ||= begin
      key = OpenSSL::PKey::RSA.new(2048)
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = OpenSSL::BN.rand(64)
      certificate.subject = OpenSSL::X509::Name.parse('/C=CZ/O=QES Test/CN=Test TSA')
      certificate.issuer = tsa_root_certificate.subject
      certificate.public_key = key.public_key
      certificate.not_before = Time.current - 60
      certificate.not_after = Time.current + 1.day
      factory = OpenSSL::X509::ExtensionFactory.new
      factory.subject_certificate = certificate
      factory.issuer_certificate = tsa_root_certificate
      certificate.add_extension(factory.create_extension('keyUsage', 'digitalSignature', true))
      certificate.add_extension(factory.create_extension('extendedKeyUsage', 'timeStamping', true))
      certificate.sign(tsa_root_key_and_certificate.first, OpenSSL::Digest.new('SHA256'))

      [key, certificate]
    end
  end

  def build_timestamp_token(imprint, key:, certificate:, algorithm: 'SHA256', at: Time.current)
    digest_algorithm = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::ObjectId.new('2.16.840.1.101.3.4.2.1'), OpenSSL::ASN1::Null.new(nil)
    ])
    tst_info = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Integer.new(1),
      OpenSSL::ASN1::ObjectId.new('1.2.3.4.1'),
      OpenSSL::ASN1::Sequence.new([digest_algorithm, OpenSSL::ASN1::OctetString.new(imprint)]),
      OpenSSL::ASN1::Integer.new(OpenSSL::BN.rand(64)),
      OpenSSL::ASN1::GeneralizedTime.new(at.utc)
    ]).to_der
    attributes = OpenSSL::ASN1::Set.new([
      OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.9.3'),
        OpenSSL::ASN1::Set.new([OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.9.16.1.4')])
      ]),
      OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.9.4'),
        OpenSSL::ASN1::Set.new([OpenSSL::ASN1::OctetString.new(
          OpenSSL::Digest.digest(algorithm, tst_info)
        )])
      ])
    ])
    signature = key.sign(OpenSSL::Digest.new(algorithm), attributes.to_der)
    signer_info = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Integer.new(1),
      OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1.decode(certificate.issuer.to_der),
                                   OpenSSL::ASN1::Integer.new(certificate.serial)]),
      digest_algorithm,
      OpenSSL::ASN1::ASN1Data.new(attributes.value, 0, :CONTEXT_SPECIFIC),
      OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.1.11'),
                                   OpenSSL::ASN1::Null.new(nil)]),
      OpenSSL::ASN1::OctetString.new(signature)
    ])
    signed_data = OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::Integer.new(3),
      OpenSSL::ASN1::Set.new([digest_algorithm]),
      OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.9.16.1.4'),
        OpenSSL::ASN1::ASN1Data.new([OpenSSL::ASN1::OctetString.new(tst_info)], 0, :CONTEXT_SPECIFIC)
      ]),
      OpenSSL::ASN1::ASN1Data.new([OpenSSL::ASN1.decode(certificate.to_der)], 0, :CONTEXT_SPECIFIC),
      OpenSSL::ASN1::Set.new([signer_info])
    ])

    OpenSSL::ASN1::Sequence.new([
      OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.7.2'),
      OpenSSL::ASN1::ASN1Data.new([signed_data], 0, :CONTEXT_SPECIFIC)
    ]).to_der
  end

  # `config.cache_store` je v testu `:null_store` (upstream); rate limiter
  # potřebuje skutečný store jen ve svých specách (M15).
  def stub_memory_cache!
    allow(Rails).to receive(:cache).and_return(ActiveSupport::Cache::MemoryStore.new)
  end

  def configure!
    Qes::Config.reset!
    Qes::Config[:enabled] = true
    Qes::Config[:trust_roots] = pki_path('root.crt').to_s
    Qes::Config[:verification_trust_roots] = pki_path('root.crt').to_s
    Qes::Config[:require_ltv] = false
    Qes::Config[:tsa_url] = nil
    Qes::Config[:tsa_required] = false
    Qes::Config[:tsa_trust_roots] = nil
    # SSRF ochrana (SPEC § 7.4): testovací CRL server na 127.0.0.1 je explicitně povolený.
    Qes::Config[:ltv_allowed_hosts] = '127.0.0.1'
    Qes::Config[:seal_pkcs_path] = pki_path('signer-ades.p12').to_s
    Qes::Config[:seal_pkcs_password] = 'test'
  end

  # Self-signed certifikát s podvrženými QCStatements (QcCompliance + QcSSCD).
  # Musí být odmítnutý — nevede k trust rootu (SPEC § 5.2).
  # Klíč je cachovaný (keygen je 42 ms), certifikát vrací čerstvou kopii:
  # `revocation_pipeline_spec` ho přepodepisuje (issuer + CRL DP) a mutace
  # cachovaného objektu by se propsala do dalších example.
  def self_signed_qc_sscd_certificate
    key, cached = SELF_SIGNED_QC_SSCD[:pair] ||= build_self_signed_qc_sscd_pair

    [key, OpenSSL::X509::Certificate.new(cached.to_der)]
  end

  def build_self_signed_qc_sscd_pair
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = OpenSSL::BN.rand(64)
    cert.subject = OpenSSL::X509::Name.parse('/C=CZ/O=Untrusted/CN=Self Signed QES')
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.current - 60
    cert.not_after = Time.current + 1.day

    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = cert
    factory.issuer_certificate = cert
    cert.add_extension(factory.create_extension('keyUsage', 'digitalSignature', true))
    cert.add_extension(OpenSSL::X509::Extension.new('1.3.6.1.5.5.7.1.3', qc_statements_der))
    cert.sign(key, OpenSSL::Digest.new('SHA256'))

    [key, cert]
  end

  SELF_SIGNED_QC_SSCD = {}

  def qc_statements_der
    OpenSSL::ASN1::Sequence(
      [
        OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId.new('0.4.0.1862.1.1')]),
        OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId.new('0.4.0.1862.1.4')])
      ]
    )
  end

  # Spustí lokální HTTP server s CRL (127.0.0.1:8765/root.crl) pro dobu bloku.
  def with_crl_server(crl_name = 'root.crl')
    server = TCPServer.new('127.0.0.1', CRL_PORT)
    body = pki_path(crl_name).binread

    thread = Thread.new do
      loop do
        socket = server.accept
        socket.gets
        socket.gets until socket.gets.to_s.strip.empty?
        socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n" \
                     "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n")
        socket.write(body)
        socket.close
      end
    rescue IOError, Errno::EBADF
      nil
    end

    yield
  ensure
    server&.close
    thread&.kill
  end
end

RSpec.configure do |config|
  config.include QesHelpers

  # `Qes::Config` override jsou proces-globální: bez resetu prosakuje
  # `Qes::Config[:enabled] = false` z `spec/requests/qes_disabled_spec.rb` do
  # souborů, které `QesHelpers.configure!` nevolají, a výsledek pak závisí na
  # pořadí souborů.
  config.after { Qes::Config.reset! }

  # `RateLimit::STORE` je proces-globální `MemoryStore` (ne `Rails.cache`) a SQLite po
  # rollbacku recykluje `submitter.id`, takže se počítadla z předchozích example
  # sčítají: `spec/system/signing_form_spec.rb` (2FA) pak spadne na `too_many_attempts`
  # a `Send verification code` neodešle e-mail. V produkci je sdílený stav žádoucí,
  # v testech potřebujeme čistý start pro každý example.
  config.before { RateLimit::STORE.clear }
end
