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

  # Smíšená obálka: upstream `update_template_fields!` běží jen při prázdném
  # `template_fields`, snapshot proto musí být úplný už při vzniku obálky.
  it 'snapshots schema and submitters together with the fields' do
    template = QesHelpers.build_qes_submission(count: 2).template

    submission = template.submissions.create!(account: template.account, created_by_user: template.author)

    expect(submission.template_fields).to eq(template.fields)
    expect(submission.template_schema).to eq(template.schema)
    expect(submission.template_submitters).to eq(template.submitters)
  end

  it 'keeps random order for a template without qes fields' do
    template = build_template!
    submission = create(:submission, template:, account: template.account, submitters_order: 'random')

    expect(submission.reload.submitters_order).to eq('random')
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
