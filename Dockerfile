# Stage 1: Build
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy .csproj first so Docker caches the restore layer when dependencies are unchanged
COPY ["Data Quality Checker/Data Quality Checker.csproj", "Data Quality Checker/"]
RUN dotnet restore "Data Quality Checker/Data Quality Checker.csproj"

# Copy remaining source and publish
COPY . .
WORKDIR "/src/Data Quality Checker"
RUN dotnet publish "Data Quality Checker.csproj" -c Release -o /app/publish /p:UseAppHost=false

# Stage 2: Runtime (no SDK — smaller final image)
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app
RUN mkdir -p /app/App_Data && chown -R $APP_UID:$APP_UID /app/App_Data
EXPOSE 8080
COPY --from=build /app/publish .
USER $APP_UID
ENTRYPOINT ["dotnet", "DataQualityChecker.dll"]