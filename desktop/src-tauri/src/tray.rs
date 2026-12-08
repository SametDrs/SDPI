use tauri::{menu::{Menu,MenuItem}, tray::{MouseButton,MouseButtonState,TrayIconBuilder,TrayIconEvent}, AppHandle, Manager};
use crate::Phase;
use windows::{core::HSTRING, Data::Xml::Dom::XmlDocument, UI::Notifications::{ToastNotification,ToastNotificationManager}};

pub fn first_hide_notification() -> windows::core::Result<()> {
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(r#"<toast duration="short"><visual><binding template="ToastGeneric"><text>SDPI</text><text>SDPI sistem tepsisinde çalışmaya devam ediyor.</text></binding></visual></toast>"#))?;
    let notification = ToastNotification::CreateToastNotification(&doc)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from("com.sdpi.app"))?.Show(&notification)
}

pub fn show(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app,"show","Göster",true,None::<&str>)?;
    let toggle = MenuItem::with_id(app,"toggle","Başlat",true,None::<&str>)?;
    let quit = MenuItem::with_id(app,"quit","Çıkış",true,None::<&str>)?;
    let menu = Menu::with_items(app,&[&show_item,&toggle,&quit])?;
    let mut builder = TrayIconBuilder::with_id("sdpi").menu(&menu).show_menu_on_left_click(false).tooltip("SDPI · Kapalı");
    if let Some(icon) = app.default_window_icon() { builder = builder.icon(icon.clone()); }
    builder.on_tray_icon_event(|tray,event| {
        if matches!(event,TrayIconEvent::Click {button:MouseButton::Left,button_state:MouseButtonState::Up,..}) { show(tray.app_handle()); }
    }).on_menu_event(|app,event| match event.id.as_ref() {
        "show" => show(app),
        "toggle" => { let app=app.clone(); tauri::async_runtime::spawn(async move { let _ = crate::toggle(app).await; }); },
        "quit" => crate::begin_quit(app),
        _ => {},
    }).build(app)?;
    app.manage(toggle);
    Ok(())
}

pub fn update(app: &AppHandle, phase: Phase) {
    let (label,action) = match phase {
        Phase::Stopped => ("Kapalı","Başlat"), Phase::Starting => ("Bağlanıyor…","Başlatılıyor…"),
        Phase::Running => ("Koruma aktif","Durdur"), Phase::Stopping => ("Durduruluyor…","Durduruluyor…"),
        Phase::Error => ("Hata","Tekrar dene"),
    };
    if let Some(tray) = app.tray_by_id("sdpi") {
        let _ = tray.set_tooltip(Some(format!("SDPI · {label}")));
        if let Some(icon) = app.default_window_icon() {
            let mut pixels = icon.rgba().to_vec();
            let (w,h) = (icon.width(),icon.height());
            let radius = w.min(h) as f32 * 0.18;
            let color = match phase {
                Phase::Stopped => [91,100,117,255], Phase::Running => [61,220,151,255],
                Phase::Error => [255,93,108,255], _ => [245,181,68,255],
            };
            for y in 0..h {
                for x in 0..w {
                    if (x as f32 - (w as f32 - radius - 1.)).hypot(y as f32 - (h as f32 - radius - 1.)) <= radius {
                        let i = ((y*w+x)*4) as usize;
                        pixels[i..i+4].copy_from_slice(&color);
                    }
                }
            }
            let _ = tray.set_icon(Some(tauri::image::Image::new_owned(pixels,w,h)));
        }
    }
    if let Some(item) = app.try_state::<MenuItem<tauri::Wry>>() {
        let _ = item.set_text(action);
        let _ = item.set_enabled(!matches!(phase,Phase::Starting|Phase::Stopping));
    }
}
