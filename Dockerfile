# HELQ-R — sunucu imajı (Render, Railway, Fly.io gibi ücretsiz Docker sunucularında çalışır)
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/QRGuard.Api/QRGuard.Api.csproj -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app/publish .
# Kara listelerin hazır kopyası imaja konur: sunucu uyandığında listeler saniyeler içinde hazır olur,
# ardından güncel sürümleri arka planda indirilir.
ADD https://raw.githubusercontent.com/elliotwutingfeng/USOM-Blocklists/main/urls.txt /app/data/blocklists/usom.txt
ADD https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt /app/data/blocklists/threat-intel.txt
ENV QRGUARD_NO_BROWSER=1 \
    ASPNETCORE_ENVIRONMENT=Production \
    QRGuard__BlocklistCacheDirectory=/app/data/blocklists \
    DOTNET_GCHeapHardLimit=0x14000000
EXPOSE 10000
CMD ["sh", "-c", "ASPNETCORE_URLS=http://0.0.0.0:${PORT:-10000} exec dotnet QRGuard.Api.dll"]
