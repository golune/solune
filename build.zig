const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const core = b.addModule("solune", .{
        .root_source_file = b.path("src/vault.zig"),
        .target = target,
        .optimize = optimize,
    });
    if (target.result.os.tag == .linux) {
        const executable = b.addExecutable(.{
            .name = "solune",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/main.zig"),
                .target = target,
                .optimize = optimize,
            }),
        });
        b.installArtifact(executable);
        const run = b.addRunArtifact(executable);
        run.addPassthruArgs();
        b.step("run", "Run Solune").dependOn(&run.step);
    }
    const desktop = b.option(bool, "desktop", "Build the Qt desktop on the host") orelse
        (target.result.os.tag == .linux and target.query.isNative());
    if (desktop) {
        const askpass = b.addExecutable(.{
            .name = "solune-askpass",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/ssh_askpass.zig"),
                .target = target,
                .optimize = .safe,
                .strip = true,
            }),
        });
        b.installArtifact(askpass);
        const desktop_core = b.addLibrary(.{
            .name = "solune_desktop_core",
            .linkage = .static,
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/desktop_core.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
                .pic = true,
            }),
        });
        desktop_core.bundle_compiler_rt = true;
        desktop_core.root_module.linkSystemLibrary("libcrypto", .{});
        const link = b.addSystemCommand(&.{"sh"});
        link.addFileArg(b.path("src/desktop/build-adapter"));
        const desktop_binary = link.addOutputFileArg("solune-desktop");
        link.addFileArg(b.path("src/desktop/main.cpp"));
        link.addArtifactArg(desktop_core);
        link.addFileInput(b.path("src/desktop/core.h"));
        link.addFileInput(b.path("src/desktop/exchange.h"));
        link.addFileInput(b.path("src/desktop/keepass.h"));
        link.addFileInput(b.path("src/desktop/openpgp.h"));
        link.addFileInput(b.path("src/desktop/ssh.h"));
        link.addFileInput(b.path("src/desktop/hardware.h"));
        const install = b.addInstallFileWithDir(desktop_binary, .bin, "solune-desktop");
        b.getInstallStep().dependOn(&install.step);
        b.installFile("assets/solune.png", "share/icons/hicolor/256x256/apps/org.solune.Solune.png");
        b.installFile("assets/eff-words.txt", "share/solune/eff-words.txt");
        b.installFile("src/desktop/org.solune.Solune.desktop", "share/applications/org.solune.Solune.desktop");
        const desktop_tests = b.addTest(.{ .root_module = desktop_core.root_module });
        const run_desktop = b.addRunArtifact(desktop_tests);
        b.step("test-desktop-core", "Test the desktop credential and vault engine")
            .dependOn(&run_desktop.step);
        const test_link = b.addSystemCommand(&.{"sh"});
        test_link.addFileArg(b.path("src/desktop/build-adapter"));
        const test_binary = test_link.addOutputFileArg("solune-gui-test");
        test_link.addFileArg(b.path("src/desktop/gui_test.cpp"));
        test_link.addArtifactArg(desktop_core);
        test_link.addArg("-lQt6Test");
        test_link.addFileInput(b.path("src/desktop/main.cpp"));
        test_link.addFileInput(b.path("src/desktop/core.h"));
        test_link.addFileInput(b.path("src/desktop/exchange.h"));
        test_link.addFileInput(b.path("src/desktop/keepass.h"));
        test_link.addFileInput(b.path("src/desktop/openpgp.h"));
        test_link.addFileInput(b.path("src/desktop/ssh.h"));
        test_link.addFileInput(b.path("src/desktop/hardware.h"));
        const test_offscreen = b.addSystemCommand(&.{"env"});
        test_offscreen.addArg("QT_QPA_PLATFORM=offscreen");
        test_offscreen.addFileArg(test_binary);
        b.step("test-desktop", "Exercise desktop workflows offscreen")
            .dependOn(&test_offscreen.step);
        const test_wayland = b.addSystemCommand(&.{"env"});
        test_wayland.addArg("QT_QPA_PLATFORM=wayland");
        test_wayland.addFileArg(test_binary);
        test_wayland.addPassthruArgs();
        b.step("test-wayland", "Exercise desktop workflows on the existing Wayland session")
            .dependOn(&test_wayland.step);
        const test_clipboard = b.addSystemCommand(&.{"python3"});
        test_clipboard.addFileArg(b.path("tests/wayland_clipboard.py"));
        test_clipboard.addFileArg(test_binary);
        b.step("test-wayland-clipboard", "Exercise clipboard ownership on an isolated Wayland seat")
            .dependOn(&test_clipboard.step);
    }
    const signature = b.addModule("solune_signature", .{
        .root_source_file = b.path("src/crypto/signature.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    signature.linkSystemLibrary("libcrypto", .{});
    const signature_tests = b.addTest(.{ .root_module = signature });
    const run_signature_tests = b.addRunArtifact(signature_tests);
    b.step("test-openssl", "Test conventional OpenSSL signatures")
        .dependOn(&run_signature_tests.step);

    const tests = b.addTest(.{ .root_module = core });
    const run_tests = b.addRunArtifact(tests);
    b.step("test", "Run Solune tests").dependOn(&run_tests.step);
}
