using System.Security.Cryptography;
using System.Text;
using TswapCore;
using Xunit;

namespace TswapTests;

/// <summary>
/// The generated install scripts, byte for byte: users run them with privileges, so no change to
/// <see cref="InstallScript"/> may alter one unnoticed. Each variant of <see cref="InstallScriptVariants"/> is pinned
/// by its UTF-8 length and SHA-256. A deliberate change to a script updates <see cref="Pinned"/> with the lines the
/// failure message prints, after reading the difference in the scripts themselves.
/// </summary>
public class InstallScriptGoldenTests
{
    // name, UTF-8 bytes, SHA-256 of the UTF-8 bytes
    private const string Pinned = """
        powershell 4347 0d22431b17f79d351d2db92b79fcd6acddeed015e5b656654018a0b02ee92194
        linux/plain/no-module 7383 7998ae71ee4857c584a46c569e621a80bed41d74f9a9c5be38517359e6b2e764
        linux/plain/module 8284 fd4ec56efa9336f9524fad7867e21e5a5aa3d19c3b4bc7caf5aee814d405af2c
        macos/plain/no-dylib 3444 4b5a1f379ec4da73d2f8c99a91a29f1108028079280d318f8c8efd0f35f00685
        macos/plain/dylib 3713 c8dc71429dd4610c038e619bef3d70c310bc2fe0dc3394d4a396597390718027
        linux/empty/no-module 7367 3f7c69a858ff4166f4384eee2c35eb886edcdbd2a62c876c3fe9553c5aa130f1
        linux/empty/module 8268 b0fad66d78bb98a3b98dd0c37caa9446edec97ccfc3c1f8f01e4bc4c32a6815b
        macos/empty/no-dylib 3428 c0c0188e41af86b219c390800a5cc60b8e5850fc9eeb70c6ddba8df27f3c690c
        macos/empty/dylib 3697 faec68d6a9f093cb0ad9df7110957d586f345ae0eeca6983a339133073650e3d
        linux/space/no-module 7400 f84a833afaf02be53c23ccc6d4096573cfef57106f6d9deb4b36f8e1758a1c7e
        linux/space/module 8301 13b0d07182eb0e267555b79ba879a84c9052757950add2fb813a4fd442023061
        macos/space/no-dylib 3461 7560efbadd76b37f789abb5e5127f1e6630686a55ceb626cefe3fce259d1acf6
        macos/space/dylib 3730 f68e7dbbbd68bcbf742b504dc1aecb05384f765a0d6f46ec6c23e0638030942e
        linux/non-ascii/no-module 7395 bde6ab1909816728f9e39fa7587e010896321f52c8ac122513a49101828fe50e
        linux/non-ascii/module 8296 e4cfe51b80c62c9b41160fe1b952b9894f57b0ec8df4fb2b7a1940e1cff10215
        macos/non-ascii/no-dylib 3456 67fd17d78935311499b1532b46249b1ef84d5781437d41e99306322d5bf8fa30
        macos/non-ascii/dylib 3725 af982d33c8c1282ac183935531e1423d49bd079fa11416c2ece92a29680ea380
        linux/single-quote/no-module 7386 850b77dbc8672fcc2b634fee4042ba59633b42eb9f9594abc116be58d7440fe5
        linux/single-quote/module 8287 2804dace934152a52b40b464081ae27718320e614bdd9d8fb3201df2aac52e61
        macos/single-quote/no-dylib 3447 9994394fc33b70c4a580141241ae7ec22bf44bd7e177d2c7489ffe01dbc34bec
        macos/single-quote/dylib 3716 110e15e907baeb8613f2aa925ad0991741e72e64a0f281d01a32ce9e46895929
        linux/double-quote/no-module 7381 efb1857e7a5d656369520bb1db94eda85fe0bc25343ffcdb95d90413bbc7cedb
        linux/double-quote/module 8282 32303106b7c990309147cecce62190c47853009fd120a03aa60718c3d9463bea
        macos/double-quote/no-dylib 3442 ea3a4111763140a58d76c3a423074db0e94a9b2a3753a6fcff7191e1dae4d0db
        macos/double-quote/dylib 3711 a54551d81c995cefd5afc2b5d24485ce249ad6c7c65c941fac34904578ee7b2f
        linux/dollar/no-module 7383 ed2077cb37104703154aae24bc955c3c7f677301e9e2f9b33a8f38cf1617457b
        linux/dollar/module 8284 22fda79272b216ac68ccd5d399f0744ad8aac099f65abc4deec5298a1c466178
        macos/dollar/no-dylib 3444 ab0721b1be9ba9a224be9708f73376ffc750366acee7b73865359fa1d002a040
        macos/dollar/dylib 3713 0be207eb0e42e9e1d9b84194537234fb8605a6ba51c2bbbfca4ba27f97c3af2f
        linux/backtick/no-module 7382 0cc594be95b6bdc635c5f3a19cc61f7c88bdeaed5add61b065fe21c288689d58
        linux/backtick/module 8283 7198a8be6ef3645d94e4c700148a4fde7e9e78e8664b4995dd5a353bbd9f2006
        macos/backtick/no-dylib 3443 9385aad7a596079846f30e07eec7ca8700d4f1d88c1ca14229c4813e632a6dcf
        macos/backtick/dylib 3712 9efa9f9ce4edf58ea695af743b1b5bc4bbf8e1f71e7ba21bc5371ca7ae7aa92c
        linux/backslash/no-module 7381 9311eefb4394db7da8b967b3a3ced60a93681b8f6bbce9585dbcf53cf7f7ebe9
        linux/backslash/module 8282 0ef326d6bdbc6fc7c91cd7dcc3a1cd42630d43a7b94e2073f56ea58944223c1d
        macos/backslash/no-dylib 3442 60aa106ead9a47697250429e36cc6ed20c271a360e7191a802cdf63e944cb77e
        macos/backslash/dylib 3711 f98c9d7e314df4de057ae8817f70e995d02c8b574f0081b1e3f8c699dc92501d
        linux/bang/no-module 7381 25b278db49c7016b21cfc84f054ddbe9415d858bedc47acf6e6299cff2cf01c2
        linux/bang/module 8282 9924ccd579f441114190adcc612621d18bb05888a52d80c130b4d99cec35f5fd
        macos/bang/no-dylib 3442 202a9fd022de72def61556c9679c8cbe71b4675e9f642d2b56722934cf772132
        macos/bang/dylib 3711 40d1cce86d93373928f92c1804611d7fef57c923fcc0f8f56d89ba93b255a832
        linux/newline/no-module 7381 5e63d4149ba9fd966d9c4617bf96c033807eb260a29933625cf26a5bdb24a28d
        linux/newline/module 8282 dc6a7a04b7b256be3529faadedb4f408001e3c5b9e1ace254daeeebe8356fe05
        macos/newline/no-dylib 3442 aa3e8407240bf3f9c9a4bcce258501f5478fde4882ef07a9decdcac4db8baff8
        macos/newline/dylib 3711 e87b77495e6ca8d5bcec72b5bc32ed9854fb899dfa5d64b832cea3057a467a3c
        linux/tab/no-module 7381 f2f12dc7e9c32966f5a64b3a5ec52d395cf247ef2b25de69b80746613d74aa3d
        linux/tab/module 8282 3513a0a8da27a768c937d75b75499e803ad655f7a8c090158bbbba73dd1a8b7a
        macos/tab/no-dylib 3442 f476007076e2c565878105f088de9c8d789d3d117704ee8fb722ec9cc839bec5
        macos/tab/dylib 3711 3194e827a0c551207f4c5c0900c51dbec0b99c36782c872d33f38de70de23ae9
        linux/delete/no-module 7381 6fc9a7366058eaf3223f2aa969a5c2b091a7fcd166d2745f4a17850e51e2d0aa
        linux/delete/module 8282 b2c9e777472354456eb133881f1c360b843c94af63244ffb5731b4044d981d12
        macos/delete/no-dylib 3442 e1225dc0ba160e6fc3add8a636f8265477c080d702cce60d2dd144519f811534
        macos/delete/dylib 3711 e242fa24a1bd325e06933d7406243da2838838a8556b22862885ca068cebfb79
        linux/c1-control/no-module 7382 d9b7a06077d488ad0c52826da6d41b8952a48ce1589da1c390eb82ac57f653df
        linux/c1-control/module 8283 ddbe819846f890b34be7a53929c8d9b80be68b3b0098902f96c6d522145e8692
        macos/c1-control/no-dylib 3443 b2017cc3ad5ad58fe696af572ce0cdacef523f39a165960e110f97dbfc5706fc
        macos/c1-control/dylib 3712 6f0df3a5ceed6c10ba86f065bba390ef09daeafa6a85fbc7ea765d38abc31c50
        linux/single-quotes-and-dollar/no-module 7404 d4d2e05bc06a4f70605e0aa1bb42cd13f2923f3253691dac828576640262bfb7
        linux/single-quotes-and-dollar/module 8305 99bfd15755a0af8a73d55489d64d2621a5c398ceb2da166e5826fe2edd49aa16
        macos/single-quotes-and-dollar/no-dylib 3465 f7d265d88e5c61418cae244a37d0ac6b9b5ce788e5f6bcca277799f0ce62d0e4
        macos/single-quotes-and-dollar/dylib 3734 cc28636992c793b1aacf0249af056ebbc393a1410b8b69dbaca5646f5801a505
        linux/names-binary-placeholder/no-module 7407 2ff65bc336ca48abb99ed23c29394db75278ea832e022bc6e31e573e613f91f6
        linux/names-binary-placeholder/module 8308 2019c8f9fe103a617a3f6cab6f4ba64ef730e3f2ceee8ec669f3f5b1034fd003
        macos/names-binary-placeholder/no-dylib 3468 2eeae3d575432eaeadcf34485c9bdb02c55f65b2137609464544722be6b5db72
        macos/names-binary-placeholder/dylib 3737 1ebc6f67a4d2d4f8a947ce216edbeede0b1faa9fa1a47f3e49a8ec0f4f7f2418
        linux/names-broker-placeholder/no-module 8316 ccd91b552875f68974ad4df6b4d6c84741edb6eb1e96097111497847e0509e06
        linux/names-broker-placeholder/module 10118 537aec6f600157c2bdd1e9b97c5d0448593a7c6b557118f49fd19a41fe56092c
        macos/names-broker-placeholder/no-dylib 3468 8e6da8facace680c8de920e7d249f2703488bcd11a25a1b64da1e348139d1092
        macos/names-broker-placeholder/dylib 3737 cbacb616ff9fa281ef6419aabd703d5b1e15ca4905ccbde94f3f447a8ab21a18
        linux/names-running-placeholder/no-module 7817 82ff65cd92f54c06f49ae2c8b6548df35f3c6b63ca9287183613ff41bfeba958
        linux/names-running-placeholder/module 8718 dd0fe9fee207b40a345b4080cc17a5e7278bf669dab0df80336e62d3cc9fd258
        macos/names-running-placeholder/no-dylib 3661 1d2a8a39d0842d7561fdea0d01a4a7dd3c9dac1e3cf7a6e41578e458b437ee03
        macos/names-running-placeholder/dylib 3930 fecdc210c555ca38c1c842794659bc98429cb284248e28aa27a545c27e49742f
        linux/names-macos-steps-placeholder/no-module 7414 397514511d3dfb58f7390810b54e8a0b2b0fe7b58aa614c773ab5b536ed84db5
        linux/names-macos-steps-placeholder/module 8315 c1c94d0217ffdb962f79c342ba342c0d2d53a5a4f6de28ec96e7562d8d55daa1
        macos/names-macos-steps-placeholder/no-dylib 3475 f8312eb8f14eed11c20a845b456c52a753f29386f2a10b51e54ebd7f54ff1140
        macos/names-macos-steps-placeholder/dylib 3744 f713cdbaef88ebf75d23f5d006215945b11cee371a717d892e5084b3aea7076e
        linux/names-dylib-placeholder/no-module 7417 f4f2f5adba1fafc13bab4b4728e52c56f389a66e851730e4e4c02c4c239b10cf
        linux/names-dylib-placeholder/module 8318 75e9ab8da75d4b162244893bcf4d214a8e1269d79297e017cef26c23a0bee40d
        macos/names-dylib-placeholder/no-dylib 3439 be5938e6ba6f3e4b2386eccf0d6a9054fb332269725b03d3c6473829519a623b
        macos/names-dylib-placeholder/dylib 3977 4df0aa17ceb8bc89833e372ce2c1be5879c849279df99099c521c4ac6acacfaa
        linux/plain/explicit-null-module 7383 7998ae71ee4857c584a46c569e621a80bed41d74f9a9c5be38517359e6b2e764
        linux/plain/empty-module 8236 de4a08f3c88e473d5d528c4a64dbc8ba91a4690c0d9235e56ead90af2813b756
        linux/plain/non-ascii-module 8268 3e03cf88196d44ec1866d3300557e0023a1f97d8882ceabb8dce7a4053b52ee5
        linux/plain/long-module 17572 f3d5bd4083d0240405e3e5e10becf6d3f739eea1176e9c2c2debc7b1da6db098
        macos/plain/explicit-not-installed 3713 c8dc71429dd4610c038e619bef3d70c310bc2fe0dc3394d4a396597390718027
        macos/plain/empty-dylib 3701 a4f5de9b29a05908190123a437f19585dfe337c06d409e6f760748ac309ffc76
        macos/plain/one-byte-dylib 3705 cb7080048786bb02d3e09d1302ee4746b8e159ced74f86dcf7576ea22c5cefa2
        macos/plain/every-byte-dylib 4045 b1711e31b1558c6be2f10da213b0771911213e4e71cb26f1eb5ab6366b3fab3e
        macos-installed/plain/no-dylib 2289 47aea5bac1bca6ec83ed37de9d32087e514c7f622b673542eefbf853a778a920
        macos-installed/plain/dylib 2289 47aea5bac1bca6ec83ed37de9d32087e514c7f622b673542eefbf853a778a920
        macos-installed/single-quotes-and-dollar/dylib 2289 47aea5bac1bca6ec83ed37de9d32087e514c7f622b673542eefbf853a778a920
        macos-installed/names-running-placeholder/dylib 2289 47aea5bac1bca6ec83ed37de9d32087e514c7f622b673542eefbf853a778a920
        """;

    private static string Line(string name, string script)
    {
        var bytes = Encoding.UTF8.GetBytes(script);
        return $"{name} {bytes.Length} {Convert.ToHexStringLower(SHA256.HashData(bytes))}";
    }

    [Fact]
    public void EveryVariant_IsTheScriptPinnedByLengthAndSha256()
    {
        var actual = InstallScriptVariants.All().Select(v => Line(v.Name, v.Script)).ToArray();
        var pinned = Pinned.Split('\n');

        var changed = actual.Except(pinned).ToArray();
        var gone = pinned.Except(actual).ToArray();
        Assert.True(changed.Length == 0 && gone.Length == 0,
            "Generated install scripts differ from the pinned ones.\nGenerated now, not pinned:\n" + string.Join("\n", changed) +
            "\nPinned, not generated now:\n" + string.Join("\n", gone));
        Assert.Equal(pinned, actual);
    }

    [Fact]
    public void TheVariants_HaveDistinctNames_AndCoverBothQuotingForms()
    {
        var all = InstallScriptVariants.All();
        Assert.Equal(all.Count, all.Select(v => v.Name).Distinct().Count());
        Assert.Contains(all, v => v.Name.StartsWith("linux/", StringComparison.Ordinal) && v.Script.Contains("\nBINARY=\"/"));
        Assert.Contains(all, v => v.Name.StartsWith("linux/", StringComparison.Ordinal) && v.Script.Contains("\nBINARY='/"));
        Assert.Contains(all, v => v.Name.StartsWith("macos/", StringComparison.Ordinal) && v.Script.Contains("\nBINARY=\"/"));
        Assert.Contains(all, v => v.Name.StartsWith("macos/", StringComparison.Ordinal) && v.Script.Contains("\nBINARY='/"));
    }

    [Fact]
    public void GetScript_IsThisPlatformsGenerator_WithTheEmbeddedModule()
    {
        const string path = "/opt/tswap/tswap";
        byte[] dylib = [1, 2, 3];
        var expected = OperatingSystem.IsWindows() ? InstallScript.GetPowerShellScript()
            : OperatingSystem.IsMacOS() ? InstallScript.GetMacOSScript(path, dylib)
            : InstallScript.GetBashScript(path, InstallScript.BrokerSelinuxModule());
        Assert.Equal(expected, InstallScript.GetScript(path, dylib));
    }
}
