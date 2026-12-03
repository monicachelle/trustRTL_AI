module traffic_light (
  input            clk,
  input            rst,
  output reg [2:0] light
);
  localparam RED = 2'd0, GREEN = 2'd1, YELLOW = 2'd2;
  reg [1:0] state;
  reg [5:0] timer;
  always @(posedge clk) begin
    if (rst) begin
      state <= RED;
      timer <= 6'd0;
    end else begin
      timer <= timer + 1'b1;
      case (state)
        RED:    if (timer == 6'd40) begin state <= GREEN;  timer <= 6'd0; end
        GREEN:  if (timer == 6'd30) begin state <= YELLOW; timer <= 6'd0; end
        YELLOW: if (timer == 6'd5)  begin state <= RED;    timer <= 6'd0; end
        default: state <= RED;
      endcase
    end
  end
  always @(*) begin
    case (state)
      RED:     light = 3'b100;
      GREEN:   light = 3'b001;
      YELLOW:  light = 3'b010;
      default: light = 3'b100;
    endcase
  end
endmodule
