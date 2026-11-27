# frozen_string_literal: true

require 'rails_helper'

# Vynucení striktního pořadí u QES šablon (SPEC § 4.6).
RSpec.describe Submission do
  def build_template!(**options)
    account = create(:account)
    user = create(:user, account:)

    create(:template, account:, author: user, **options)
  end

  it 'forces preserved order for a template with a qes field' do
    template = QesHelpers.build_qes_submission(count: 2).template
    submission = create(:submission, template:, account: template.account, submitters_order: 'random')

    expect(submission.reload.submitters_order).to eq('preserved')
  end

  it 'snapshots schema and submitters together with the fields' do
    template = QesHelpers.build_qes_submission(count: 2).template
    submission = create(:submission, template:, account: template.account)
    submission.update_columns(template_schema: nil, template_submitters: nil, template_fields: nil)

    created = template.submissions.create!(account: template.account, created_by_user: template.author)

    expect(created.template_fields).to eq(template.fields)
    expect(created.template_schema).to eq(template.schema)
    expect(created.template_submitters).to eq(template.submitters)
    expect(submission).to be_present
  end

  it 'keeps random order for a template without qes fields' do
    template = build_template!
    submission = create(:submission, template:, account: template.account, submitters_order: 'random')

    expect(submission.reload.submitters_order).to eq('random')
  end

  # Pořadí se hlídá i při vzniku obálky: šablona mohla být uložená s vypnutým
  # QES (obyčejný podepisující po certifikátovém by jinak podpis zahodil).
  it 'rejects a submission whose plain signer follows a qes signer' do
    Qes::Config[:enabled] = false
    template = QesHelpers.build_qes_submission(count: 2, qes_submitter_indexes: [0]).template
    Qes::Config[:enabled] = true

    submission = build(:submission, template:, account: template.account)

    expect(submission.valid?).to be false
    expect(submission.errors[:base]).to include('qes_signers_must_be_last')
  end

  it 'accepts a submission whose plain signer precedes a qes signer' do
    template = QesHelpers.build_qes_submission(count: 2, qes_submitter_indexes: [1]).template

    submission = build(:submission, template:, account: template.account)

    expect(submission.valid?).to be true
  end

  # Nález #10: s vypnutým QES platí upstream pořadí, naše `preserved`
  # se nevynucuje.
  it 'keeps random order when QES is disabled' do
    template = QesHelpers.build_qes_submission(count: 2).template
    Qes::Config[:enabled] = false

    submission = create(:submission, template:, account: template.account, submitters_order: 'random')

    expect(submission.reload.submitters_order).to eq('random')
  end
end
