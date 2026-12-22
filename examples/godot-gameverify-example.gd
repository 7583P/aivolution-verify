# Drop-in Godot 4 GameVerify example (copy addons/aivolution_gameverify into an ISOLATED project)
extends Node

var _recorder: Node

func _ready() -> void:
	var RecorderScript := preload("res://addons/aivolution_gameverify/gameverify_recorder.gd")
	_recorder = RecorderScript.new()
	add_child(_recorder)
	_recorder.start_scene_load_timer("MainArena")
	call_deferred("_finish_load")

func _finish_load() -> void:
	_recorder.end_scene_load_timer("MainArena")

func export_benchmark() -> Dictionary:
	# Exports P50/P95/P99 frame times, VRAM peak, stutter ratio, and telemetrySource: RUNTIME_CAPTURED
	return _recorder.stop_and_export()
