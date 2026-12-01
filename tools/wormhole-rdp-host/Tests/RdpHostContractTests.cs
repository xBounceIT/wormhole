using System.Text.Json;
using Wormhole.Helpers;
using Wormhole.Interop.Rdp;

namespace Wormhole.RdpHost.Tests;

public sealed class RdpHostContractTests
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void OverlayRegion_ClipsOnlyTheRoundedOverlapAcrossPanes(int scale)
    {
        // This pane starts to the right of, and below, the popup's original origin.
        var popup = new RdpHostOcclusion(-120 * scale, 80 * scale, 100 * scale, 90 * scale, 12 * scale);
        var otherPane = new RdpHostOcclusion(-350 * scale, 60 * scale, 24 * scale, 20 * scale, 5 * scale);
        var local = RdpHostOverlayRegion.ToWindowCoordinates(
            -110 * scale, 100 * scale, 180 * scale, 200 * scale, [popup, otherPane]);
        Assert.Equal(popup with { X = -10 * scale, Y = -20 * scale }, Assert.Single(local));
        using var region = RdpHostOverlayRegion.Create(180 * scale, 200 * scale, local);
        Assert.NotNull(region);
        Assert.False(region.IsVisible(20 * scale, 25 * scale));
        Assert.False(region.IsVisible(80 * scale, 65 * scale));
        Assert.True(region.IsVisible(89 * scale, 69 * scale)); // transparent corner
        Assert.True(region.IsVisible(110 * scale, 25 * scale));
        Assert.True(region.IsVisible(20 * scale, 110 * scale)); // remote desktop below the popup
        Assert.Null(RdpHostOverlayRegion.Create(180 * scale, 200 * scale, []));
    }

    [Theory]
    [InlineData(3, 12)]
    [InlineData(1032, 12)]
    [InlineData(3, 7)]
    [InlineData(2308, 0)]
    public void DisconnectEvent_PreservesBothNativeReasonsForTheGoController(int code, int extendedReason)
    {
        var hostEvent = new RdpHostEvent(
            "disconnected", Code: code, Message: "Errore interno.",
            ExtendedDisconnectReason: extendedReason);

        using var document = JsonDocument.Parse(JsonSerializer.Serialize(hostEvent, JsonOptions));
        var root = document.RootElement;

        Assert.Equal("disconnected", root.GetProperty("type").GetString());
        Assert.Equal(code, root.GetProperty("code").GetInt32());
        Assert.Equal(extendedReason, root.GetProperty("extendedDisconnectReason").GetInt32());
        Assert.Equal("Errore interno.", root.GetProperty("message").GetString());
    }

    [Theory]
    [InlineData(-1, 3389)]
    [InlineData(0, 3389)]
    [InlineData(1, 1)]
    [InlineData(65535, 65535)]
    [InlineData(65536, 3389)]
    public void ProfileMapping_BoundsPortAndNormalizesOptionalIdentity(int port, int expectedPort)
    {
        var profile = new RdpHostProfile
        {
            Host = "rdp.example",
            Port = port,
            Username = " ",
            Domain = "\t",
        }.ToRdpConnectionProfile();

        Assert.Equal("rdp.example", profile.Host);
        Assert.Equal(expectedPort, profile.Port);
        Assert.Null(profile.Username);
        Assert.Null(profile.RdpDomain);
    }

    [Fact]
    public void StartCommand_MapsWireSettingsToTheActiveXProfile()
    {
        const string json = """
            {
              "op": "start",
              "profile": {
                "nodeId": "saved-rdp",
                "name": "Production RDP",
                "host": "rdp.example",
                "port": 3390,
                "username": "operator",
                "domain": "EXAMPLE",
                "screenSize": "1440x900",
                "fullScreen": true,
                "colorDepth": 24,
                "useAllMonitors": true,
                "audioMode": 2,
                "audioCaptureMode": 1,
                "keyboardHookMode": 1,
                "redirectClipboard": false,
                "redirectPrinters": true,
                "redirectSmartCards": true,
                "redirectPorts": true,
                "redirectDevices": true,
                "redirectDrives": "C,D",
                "connectionSpeed": 6,
                "desktopBackground": false,
                "fontSmoothing": false,
                "desktopComposition": false,
                "windowDrag": false,
                "menuAnimation": false,
                "visualStyles": false,
                "bitmapCaching": false,
                "autoReconnect": false,
                "serverAuthentication": 1,
                "gatewayUsageMethod": 1,
                "gatewayHostname": "gateway.example",
                "gatewayBypassLocal": true,
                "gatewayUseSameCreds": true
              }
            }
            """;

        var command = JsonSerializer.Deserialize<RdpHostCommand>(json, JsonOptions);
        Assert.NotNull(command);
        Assert.Equal("start", command.Op);
        var profile = command.Profile.ToRdpConnectionProfile();

        Assert.Equal("rdp.example", profile.Host);
        Assert.Equal(3390, profile.Port);
        Assert.Equal("operator", profile.Username);
        Assert.Equal("EXAMPLE", profile.RdpDomain);
        Assert.Equal("1440x900", profile.RdpScreenSize);
        Assert.True(profile.RdpFullScreen);
        Assert.Equal(24, profile.RdpColorDepth);
        Assert.True(profile.RdpUseAllMonitors);
        Assert.Equal(2, profile.RdpAudioMode);
        Assert.Equal(1, profile.RdpAudioCaptureMode);
        Assert.Equal(1, profile.RdpKeyboardHookMode);
        Assert.False(profile.RdpRedirectClipboard);
        Assert.True(profile.RdpRedirectPrinters);
        Assert.True(profile.RdpRedirectSmartCards);
        Assert.True(profile.RdpRedirectPorts);
        Assert.True(profile.RdpRedirectDevices);
        Assert.Equal("C,D", profile.RdpRedirectDrives);
        Assert.Equal(6, profile.RdpConnectionSpeed);
        Assert.False(profile.RdpDesktopBackground);
        Assert.False(profile.RdpFontSmoothing);
        Assert.False(profile.RdpDesktopComposition);
        Assert.False(profile.RdpWindowDrag);
        Assert.False(profile.RdpMenuAnimation);
        Assert.False(profile.RdpVisualStyles);
        Assert.False(profile.RdpBitmapCaching);
        Assert.False(profile.RdpAutoReconnect);
        Assert.Equal(1, profile.RdpServerAuthentication);
        Assert.Equal(1, profile.RdpGatewayUsageMethod);
        Assert.Equal("gateway.example", profile.RdpGatewayHostname);
        Assert.True(profile.RdpGatewayUseSameCreds);
    }

    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, false, true)]
    [InlineData(true, true, false)]
    [InlineData(false, true, true)]
    public void BoundsFlags_PreserveVisibilityAndZOrderRules(
        bool sizeChanged,
        bool reveal,
        bool expectNoZOrder)
    {
        var flags = RdpHostBoundsWindowPos.BuildFlags(sizeChanged, reveal);

        Assert.Equal(reveal, (flags & Win32Interop.SWP_SHOWWINDOW) != 0);
        Assert.Equal(expectNoZOrder, (flags & Win32Interop.SWP_NOZORDER) != 0);
        Assert.NotEqual(0u, flags & Win32Interop.SWP_NOACTIVATE);
    }

    [Fact]
    public void EventSink_DoesNotLeakSubscriberFailuresIntoComDispatch()
    {
        var sink = new MsTscAxEventsSink();
        sink.Connected += () => throw new InvalidOperationException("handler failure");

        var error = Record.Exception(sink.OnConnected);

        Assert.Null(error);
    }
}
