package com.gpstracker

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.BatteryManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.uimanager.ViewManager

class FinderServiceModule(private val ctx: ReactApplicationContext) :
  ReactContextBaseJavaModule(ctx) {

  private var sensorManager: SensorManager? = null
  private var compassListener: SensorEventListener? = null
  private var lastEmit = 0L

  override fun getName() = "FinderService"

  @ReactMethod
  fun start(promise: Promise) {
    try {
      ContextCompat.startForegroundService(ctx, Intent(ctx, FinderService::class.java))
      promise.resolve(true)
    } catch (e: Exception) {
      promise.reject("E_START", e.message, e)
    }
  }

  @ReactMethod
  fun stop(promise: Promise) {
    try {
      ctx.stopService(Intent(ctx, FinderService::class.java))
      promise.resolve(true)
    } catch (e: Exception) {
      promise.reject("E_STOP", e.message, e)
    }
  }

  // Returns 100 while charging, otherwise the battery percentage
  @ReactMethod
  fun batteryPercent(promise: Promise) {
    val i = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    val level = i?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
    val scale = i?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
    val plugged = i?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
    promise.resolve(
      if (plugged != 0) 100 else if (level >= 0 && scale > 0) level * 100 / scale else -1
    )
  }

  @ReactMethod
  fun alert(title: String, text: String) {
    try {
      if (Build.VERSION.SDK_INT >= 26) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
          NotificationChannel("tag_alerts", "Tag alerts", NotificationManager.IMPORTANCE_HIGH)
        )
      }
      val n = NotificationCompat.Builder(ctx, "tag_alerts")
        .setContentTitle(title)
        .setContentText(text)
        .setStyle(NotificationCompat.BigTextStyle().bigText(text))
        .setSmallIcon(R.mipmap.ic_launcher)
        .setPriority(NotificationCompat.PRIORITY_HIGH)
        .setAutoCancel(true)
        .build()
      NotificationManagerCompat.from(ctx).notify(System.currentTimeMillis().toInt(), n)
    } catch (e: Exception) {
      // notification permission denied: ignore
    }
  }

  // Compass heading in degrees (0 = north), sent as "compassHeading" about 10 times a second.
  // Phone held flat, top edge pointing the way you face.
    @ReactMethod
  fun startCompass() {
    if (compassListener != null) return
    val mgr = ctx.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    val sensor = mgr.getDefaultSensor(Sensor.TYPE_ROTATION_VECTOR) ?: return
    val l = object : SensorEventListener {
      override fun onSensorChanged(e: SensorEvent) {
        val now = System.currentTimeMillis()
        if (now - lastEmit < 50) return
        lastEmit = now
        val r = FloatArray(9)
        SensorManager.getRotationMatrixFromVector(r, e.values)
        val deg = if (Math.abs(r[8]) > 0.7) {
          // phone flat: the top edge is the pointer
          Math.toDegrees(Math.atan2(r[1].toDouble(), r[4].toDouble()))
        } else {
          // phone upright: the back (camera side) is the pointer
          Math.toDegrees(Math.atan2((-r[2]).toDouble(), (-r[5]).toDouble()))
        }
        ctx.emitDeviceEvent("compassHeading", (deg + 360.0) % 360.0)
      }

      override fun onAccuracyChanged(s: Sensor?, accuracy: Int) {}
    }
    mgr.registerListener(l, sensor, SensorManager.SENSOR_DELAY_GAME)
    sensorManager = mgr
    compassListener = l
  }

  @ReactMethod
  fun stopCompass() {
    compassListener?.let { sensorManager?.unregisterListener(it) }
    compassListener = null
  }

  @ReactMethod fun addListener(eventName: String) {}
  @ReactMethod fun removeListeners(count: Int) {}
}

class FinderServicePackage : ReactPackage {
  override fun createNativeModules(ctx: ReactApplicationContext): List<NativeModule> =
    listOf(FinderServiceModule(ctx))

  override fun createViewManagers(ctx: ReactApplicationContext): List<ViewManager<*, *>> =
    emptyList()
}