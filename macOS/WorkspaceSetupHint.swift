import SwiftUI

// The host knows the requested options, never the guest's installation state.
struct WorkspaceSetupHint: View {
    let offer: SetupOffer
    let dismiss: () -> Void

    private var title: String {
        if offer.plan.tools.isEmpty { return "工作区设置" }
        if !offer.network { return "工作区离线，联网后可安装开发工具" }
        return "已选 \(offer.plan.tools.count) 项开发工具 · 登录后在客机内确认安装"
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "shippingbox").font(.title2).foregroundStyle(.tint)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).fontWeight(.semibold)
                Text("手机保持前台验证。在虚拟机访达打开「My Shared Files → 工作区设置」，点「确认并应用」。")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button("知道了", action: dismiss)
                .help("本次运行不再提示。可从「文件与 USB」再次查看。")
        }
        .padding(.horizontal, 18).padding(.vertical, 10)
        .background(.bar)
    }
}
